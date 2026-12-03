# sec-01 — Centralized Security Pipeline cho Azure DevOps

Repository do **Security / DevSecOps team** quản lý. Repo này chứa toàn bộ security pipeline, scanner, ngưỡng security gate và exception cho **nhiều application repository** (dev-01, dev-02, …). Developer không thể sửa hay tắt các bước scan từ phía repo ứng dụng.

Repo được thiết kế để mở rộng theo hai chiều:

| Muốn… | Làm gì | Chi tiết |
|---|---|---|
| Thêm một app repo | Thêm 1 entry vào `apps/registry.yaml` → `python tasks.py generate` → onboard | [docs/scaling.md](docs/scaling.md#1-thêm-một-app-repo) |
| Thêm một security tool | Thêm folder `tools/<tên>/` (`tool.env` + `run.sh`) và ngưỡng trong policy | [tools/README.md](tools/README.md) |

Bộ tool mặc định:

| Tool | Mục đích | Gate mặc định |
|---|---|---|
| Gitleaks | Secret scanning (git history) | Bất kỳ secret nào → **FAIL** |
| Semgrep | SAST | `ERROR` → **FAIL**, `WARNING` → warning |
| Trivy | Dependency / SCA | `CRITICAL` → **FAIL**, `HIGH` → warning |
| Checkov *(tuỳ chọn)* | IaC misconfiguration (SARIF plugin) | chỉ warning (cấu hình được) |
| Trivy image *(app có `image:`)* | CVE + secret trong container image | `CRITICAL` có bản vá hoặc secret → **FAIL** |

App có khối `image:` chạy flow 3 stage tuần tự: **source scan → Gate 1 → build image (`docker save` artifact) → scan image → Gate 2**. Không cần registry. Xem [docs/image-scanning.md](docs/image-scanning.md).

## Kiến trúc

```
 apps/registry.yaml ──python tasks.py generate──► apps/<app>/security-{pr,ci,full}.yml   (3 pipeline mỏng / app)
                                                │ extends
                                                ▼
                                  templates/security-scan.yml   (1 job, N steps)
   ┌────────────────────────────────────────────────────────────────────────────┐
   │ checkout sec-01 + app                                                      │
   │ scripts/prepare-target.sh   → commit cần scan (PR merge commit / push),    │
   │                               SCAN_HISTORY_RANGE, SCAN_BASELINE_SHA,       │
   │                               vô hiệu hoá file suppress của các tool       │
   │ for tool in app.tools:  scripts/run-tool.sh <tool> → tools/<tool>/run.sh   │
   │                          (chỉ ghi report + exit code, không tự fail)       │
   │ scripts/security_gate.py → policies/security-gates.yaml                    │
   │                          + policies/repos/<app>.yaml          (override)   │
   │                          + policies/exceptions*.yaml          (exception)  │
   │ publish reports, SARIF, summary                                            │
   └────────────────────────────────────────────────────────────────────────────┘
```

| Sự kiện trên app repo | Pipeline | Kết quả khi có lỗi chặn |
|---|---|---|
| Tạo/cập nhật PR vào default branch | `sec-<app>-pr` (Build Validation, Required) | **Chặn merge** |
| Push lên các nhánh trong `ci_branches` (ví dụ `dev`, `main`) | `sec-<app>-ci` (repository resource trigger) | Pipeline đỏ + notification |
| Hằng tuần | `sec-<app>-full` (schedule) | Pipeline đỏ |

Vì sao dùng **1 job với nhiều step**, không tách ra nhiều job hay stage: xem [docs/design-decisions.md](docs/design-decisions.md).

## Cấu trúc thư mục

```
sec-01/
├── apps/
│   ├── registry.yaml              # NGUỒN DUY NHẤT: danh sách app + cấu hình (sửa tay)
│   └── <app>/security-*.yml       # GENERATED - không sửa tay
├── tools/                         # scanner plugins
│   ├── README.md                  # contract cho plugin
│   ├── gitleaks/  semgrep/  trivy/  checkov/   (TOOL_TARGET=source)
│   ├── trivy-image/                            (TOOL_TARGET=image)
│   └── _template/                 # khung để tạo tool mới
├── templates/
│   ├── security-scan.yml          # job template: scan source + gate
│   ├── secure-build.yml           # stages: source scan → build image → image scan
│   ├── vars/common.yml
│   └── steps/run-tool.yml, steps/security-gate.yml
├── policies/
│   ├── security-gates.yaml        # ngưỡng chung cho từng tool
│   ├── repos/<app>.yaml           # override theo app (ví dụ: audit khi mới onboard)
│   ├── exceptions.yaml            # exception chung
│   └── exceptions/<app>.yaml      # exception riêng của từng app
├── scripts/
│   ├── prepare-target.sh          # resolve PR ref / commit range / chống bypass
│   ├── run-tool.sh                # runner chung cho mọi plugin
│   ├── checkout-target.sh, build-image.sh, prepare-image-scan.sh   # flow image
│   ├── security_gate.py           # gate trung tâm
│   ├── generate_pipelines.py      # registry → pipelines (+ --check)
│   ├── onboard_azure.py           # tạo pipeline + branch policy bằng az CLI
│   └── common.sh, requirements.txt
├── pipelines/selftest.yml         # CI cho chính sec-01
├── pipelines/generate.yml         # chạy generator trên Azure (máy không có Python)
├── tasks.py                       # thay cho make: generate / check / test / lint
├── tests/                         # unit + integration tests (không cần Docker / mạng)
├── examples/dev-01-smoke/         # code "cố tình có lỗi" để test gate
└── docs/
    ├── setup-azure-devops.md      # cấu hình lần đầu
    ├── scaling.md                 # thêm app, thêm tool, vận hành nhiều repo
    ├── image-scanning.md          # flow build image + scan image
    ├── windows.md                 # làm việc trên Windows, không có make/Python
    ├── design-decisions.md        # các quyết định thiết kế (job vs step vs stage, …)
    ├── security-gates.md          # policy, exception, chống bypass
    └── troubleshooting.md
```

## Bắt đầu nhanh

1. Sửa `defaults.project` (và danh sách `apps`) trong `apps/registry.yaml`, rồi chạy `python tasks.py generate && python tasks.py check`.
2. Push lên Azure Repos với tên `sec-01`, default branch là `main`.
3. Onboard từng app:
   - Tự động: `python3 scripts/onboard_azure.py --org https://dev.azure.com/<org> --sec-project <project> --app dev-01 [--apply]`
   - Hoặc làm thủ công theo [docs/setup-azure-devops.md](docs/setup-azure-devops.md).
4. Bấm **Permit** cho repository resource ở lần chạy đầu tiên, rồi kiểm thử bằng `examples/dev-01-smoke/`.
5. Bảo vệ chính sec-01: branch policy, Security team là reviewer bắt buộc, Build Validation `selftest` (xem setup, mục 6).

## Phát triển sec-01

Không cần `make`. Mọi tác vụ chạy bằng Python ≥ 3.10 và PyYAML (`pip install -r scripts/requirements.txt`). Trên Windows, thay `python` bằng `py`. Hướng dẫn chi tiết trong [docs/windows.md](docs/windows.md).

```bash
python tasks.py generate   # sau khi sửa apps/registry.yaml
python tasks.py check      # registry + tools + policies + exceptions + generated files đồng bộ
python tasks.py test       # unit/integration tests (test bash tự skip trên Windows)
python tasks.py lint       # shellcheck (skip nếu chưa cài)
```

Không cài được Python? Chạy pipeline `pipelines/generate.yml` trên Azure rồi tải file đã sinh về (xem [docs/windows.md](docs/windows.md#cách-2-không-cài-được-python-chạy-generator-trên-azure)).

## Nguyên tắc thiết kế

- **Fail closed:** nếu scanner lỗi, thiếu report, report hỏng, hoặc tool chưa có policy thì gate fail, kể cả ở chế độ `audit`.
- **Scan đúng thứ sẽ được merge:** pipeline PR luôn checkout `refs/pull/<id>/merge` và kiểm tra PR thuộc đúng repo.
- **Không có đường bypass từ repo ứng dụng:** các file ignore/config của tool (khai báo trong `TOOL_SUPPRESSION_FILES`) bị bỏ qua, và comment `gitleaks:allow` / `nosemgrep` không có tác dụng. Exception chỉ khai báo được trong sec-01, phải có người duyệt và có hạn tối đa 90 ngày.
- **Không chặn vì nợ cũ:** PR chỉ bị chặn vì secret trong commit mới và lỗi SAST mới. Riêng dependency luôn đánh giá theo trạng thái hiện tại.
- **Cấu hình là code, có validate:** `python tasks.py check` chạy trong `selftest`, nên registry, policy hay exception sai đều không merge được vào sec-01.
- **Pin version tool:** mỗi `tools/<tool>/tool.env` pin image. Gate từ chối `:latest` và image không có tag.
