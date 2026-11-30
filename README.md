# sec-01 — Centralized Security Pipeline cho Azure DevOps

Repository do **Security / DevSecOps team** quản lý. Repo này chứa toàn bộ security pipeline, cấu hình tool, ngưỡng security gate và danh sách exception cho application repository **dev-01** (Python). Mọi thứ liên quan đến security đều nằm ở đây, nên developer không thể sửa hay tắt các bước scan từ phía repo ứng dụng.

| Tool | Mục đích | Gate mặc định |
|---|---|---|
| Gitleaks | Secret scanning (git history) | Bất kỳ secret nào → **FAIL** |
| Semgrep | SAST (Python) | `ERROR` → **FAIL**, `WARNING` → warning |
| Trivy | Dependency / SCA (`requirements.txt`, `poetry.lock`, …) | `CRITICAL` → **FAIL**, `HIGH` → warning |

## Luồng hoạt động

```
                    dev-01 (Azure Repos)
   push dev ─┐          │                       ┌── PR dev → main
   merge main┘          │                       │   (Build Validation: Required)
             ▼          │                       ▼
   pipelines/security-ci.yml            pipelines/security-pr.yml
   (repository resource trigger)        (chỉ chạy qua branch policy)
             └──────────────┬───────────────────┘
                            ▼
              templates/security-scan.yml
   ┌────────────────────────────────────────────────────────┐
   │ 1. prepare-target.sh  → xác định CHÍNH XÁC commit cần   │
   │    scan (PR merge commit / commit vừa push), phạm vi    │
   │    history, và vô hiệu hoá file suppress ở repo app     │
   │ 2. Gitleaks ─┐                                          │
   │ 3. Semgrep  ─┼─ chỉ ghi report, không tự fail vì finding│
   │ 4. Trivy    ─┘                                          │
   │ 5. security_gate.py → đọc policies/*.yaml → PASS/FAIL   │
   │ 6. Publish reports + SARIF + summary                    │
   └────────────────────────────────────────────────────────┘
                            ▼
          FAIL ở PR → PR không thể Complete (merge bị chặn)
          FAIL ở CI → pipeline đỏ + notification

   pipelines/security-full.yml: chạy hằng tuần, scan TOÀN BỘ history & code base
```

| Sự kiện trên dev-01 | Pipeline | Scan cái gì | Kết quả khi có lỗi chặn |
|---|---|---|---|
| Tạo/cập nhật PR vào `main` | `security-pr` | Merge commit `refs/pull/<id>/merge`; secrets trong các commit của PR; SAST chỉ báo **lỗi mới** so với `main` | **Chặn merge** |
| Push lên `dev` | `security-ci` | Các commit trên `dev` chưa có trong `main` | Pipeline đỏ |
| Merge vào `main` | `security-ci` | Các commit vừa được merge; SAST toàn bộ `main` | Pipeline đỏ |
| Hằng tuần | `security-full` | Toàn bộ git history + toàn bộ code | Pipeline đỏ |

## Cấu trúc thư mục

```
sec-01/
├── pipelines/
│   ├── security-pr.yml        # Build Validation cho PR → chặn merge
│   ├── security-ci.yml        # trigger khi push dev / merge main
│   ├── security-full.yml      # scheduled full scan
│   └── selftest.yml           # test chính repo sec-01 (Build Validation của sec-01)
├── templates/
│   ├── security-scan.yml      # job template chính (extends)
│   ├── gitleaks.yml / semgrep.yml / trivy.yml
│   ├── security-gate.yml      # gate + publish reports
│   └── tool-versions.yml      # pin version image của các tool
├── configs/
│   ├── gitleaks/gitleaks.toml
│   ├── semgrep/rules/         # custom rules của tổ chức
│   ├── semgrep/exclude.txt    # path loại trừ (thay cho .semgrepignore)
│   └── trivy/trivy.yaml, .trivyignore (cố ý để trống)
├── scripts/
│   ├── prepare-target.sh      # resolve PR ref / commit range / chống bypass
│   ├── run-gitleaks.sh, run-semgrep.sh, run-trivy.sh
│   ├── security_gate.py       # gate trung tâm (policy + exceptions)
│   └── common.sh, requirements.txt
├── policies/
│   ├── security-gates.yaml    # ngưỡng fail/warn cho từng tool, audit/enforce
│   └── exceptions.yaml        # exception có thời hạn, có người duyệt
├── tests/                     # unit + integration tests (chạy không cần Docker)
├── examples/dev-01-smoke/     # code "cố tình có lỗi" để test gate
└── docs/
    ├── setup-azure-devops.md  # hướng dẫn cấu hình từng bước
    ├── security-gates.md      # policy, exception, chống bypass
    └── troubleshooting.md
```

## Bắt đầu nhanh

1. Push repo này lên Azure Repos với tên `sec-01`, default branch là `main`.
2. Trong `pipelines/security-*.yml`, đổi `name: YourProject/dev-01` thành `<Project>/<Repo>` thật.
3. Tạo 4 pipeline từ 4 file YAML trong `pipelines/`.
4. Cấp quyền cho pipeline đọc dev-01 và cấu hình **Build Validation (Required)** trên `dev-01/main`.
5. Bảo vệ chính sec-01: branch policy, người duyệt bắt buộc và quyền sửa pipeline.
6. Kiểm thử bằng `examples/dev-01-smoke/`.

Chi tiết từng bước xem [docs/setup-azure-devops.md](docs/setup-azure-devops.md).

## Phát triển và kiểm thử sec-01

```bash
pip install -r scripts/requirements.txt
make test        # unit + integration tests (giả lập git origin & docker, không cần mạng)
make validate    # kiểm tra policies/*.yaml
```

Pipeline `selftest.yml` chạy các bước trên cộng thêm `shellcheck` cho mọi PR vào sec-01.

## Nguyên tắc thiết kế

- **Fail closed:** nếu scanner lỗi, thiếu report hoặc report hỏng thì gate fail, kể cả khi đang ở chế độ `audit`.
- **Scan đúng thứ sẽ được merge:** pipeline PR luôn checkout `refs/pull/<id>/merge`, kiểm tra PR thuộc đúng repo, và không tin vào ref mặc định.
- **Không có đường bypass từ repo ứng dụng:** các file `.gitleaksignore`, `.semgrepignore`, `.trivyignore` trong dev-01 bị bỏ qua, và comment `gitleaks:allow` / `nosemgrep` không có tác dụng (mặc định). Exception duy nhất hợp lệ là exception có thời hạn trong `policies/exceptions.yaml`.
- **Không chặn vì nợ cũ:** PR chỉ bị chặn vì secret trong commit mới và lỗi SAST mới. Riêng dependency (Trivy) luôn đánh giá theo trạng thái hiện tại.
- **Pin version tool:** không dùng `:latest` (xem ghi chú supply-chain trong `templates/tool-versions.yml`).
