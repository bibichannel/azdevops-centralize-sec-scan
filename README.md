# cisd-security — Security modules cho pipeline Azure DevOps

Repository do **Security / DevSecOps team** quản lý. Repo cung cấp các **module scan + security gate** mà pipeline của mọi team ứng dụng phải dùng, cùng các cơ chế kiểm tra để biết chắc là họ đang dùng.

Security team **không quan tâm team ứng dụng build thế nào**. Team ứng dụng tự viết build/deploy (có image hay không cũng được), và pipeline của họ `extends` **envelope** của repo này. Envelope tự chèn các stage bảo mật vào trước và sau phần của họ. Cái gì được scan và gate chặt đến đâu thì do repo này quyết định lúc chạy, không phải do pipeline của team.

## Mô hình

```
                     azure-pipelines.yml  (repo của team app, team tự sở hữu)
                     extends: templates/envelope.yml@security   (pin refs/tags/v2)
                                         │
   ┌─────────────────────────────────────▼──────────────────────────────────────┐
   │ security_source ──► buildStages của team ──► security_image ──► deployStages │
   │  scan source + gate      (dependsOn +          scan image +      (chỉ chạy khi│
   │  (luôn chạy đầu tiên)     condition bị bọc)     SBOM + gate       cả 2 gate pass)│
   └──────────────────────────────────────────────────────────────────────────────┘
            ▲ tools, settings, ngưỡng, exception, kill switch: đọc lúc chạy từ repo này

   Lớp bảo vệ khác (team app không sửa được):
     sec-<app>-pr     PR gate (Build Validation, Required), YAML nằm trong repo này
     sec-<app>-full   full scan hằng tuần
     compliance audit  hằng ngày: pipeline nào không dùng envelope / bị sửa / repo chưa đăng ký
     Required template check  trên environment / service connection: không extends envelope = không deploy được
```

| Lớp | Chặn cái gì | Ai sở hữu YAML |
|---|---|---|
| Envelope (`templates/envelope.yml`) | Build/deploy khi code hoặc image có lỗi bảo mật | Security (template), team app (phần build/deploy) |
| `sec-<app>-pr` + Build Validation | **Merge** vào default branch | Security |
| Required reviewer trên `/azure-pipelines.yml` | Sửa pipeline của app mà không có Security duyệt | Security (branch policy) |
| Required template check | Deploy bằng pipeline không extends envelope | Security (check trên resource) |
| Compliance audit | Phát hiện drift, repo mới chưa onboard, envelope cũ | Security |
| `sec-<app>-ci` (`pipeline: managed`) | Scan push cho app **chưa có** pipeline riêng | Security |

## Bộ tool mặc định

| Tool | Mục đích | Gate mặc định |
|---|---|---|
| Gitleaks | Secret scanning (git history) | Bất kỳ secret nào → **FAIL** |
| Semgrep | SAST | `ERROR` → **FAIL**, `WARNING` → warning |
| Trivy | Dependency / SCA | `CRITICAL` → **FAIL**, `HIGH` → warning |
| Checkov *(tuỳ chọn)* | IaC misconfiguration (SARIF plugin) | chỉ warning |
| Trivy image | CVE + secret trong container image | `CRITICAL` có bản vá hoặc secret → **FAIL** |
| SBOM (Trivy CycloneDX) | Danh mục thành phần của repo và image | không gate, publish kèm report |

## Cấu trúc thư mục

```
cisd-security/
├── templates/
│   ├── envelope.yml               # template mọi pipeline của app phải extends
│   └── security-scan.yml          # template của các pipeline do security sở hữu (pr / full / ci)
├── modules/                       # các khối dựng envelope (và dùng chung với security-scan.yml)
│   ├── source-scan-job.yml        # job scan source + gate
│   ├── image-scan-job.yml         # job scan image + SBOM + gate
│   ├── vars.yml                   # biến của job security (vô hiệu hoá env bị tiêm vào)
│   ├── steps/resolve.yml          # đọc registry + switches lúc chạy
│   ├── steps/gate.yml             # gate + publish report
│   ├── steps/save-image.yml       # DÀNH CHO TEAM APP: lưu image thành artifact
│   └── generated/*-tools.yml      # GENERATED: 1 step / scanner
├── apps/
│   ├── registry.yaml              # NGUỒN DUY NHẤT: app nào, scan gì, có bắt buộc image không
│   └── <app>/                     # GENERATED: security-pr/full(/ci).yml, app-pipeline.yml (starter)
├── policies/
│   ├── security-gates.yaml        # ngưỡng từng tool
│   ├── repos/<app>.yaml           # override theo app
│   ├── exceptions.yaml, exceptions/<app>.yaml   # exception có hạn (≤ 90 ngày)
│   ├── switches.yaml              # kill switch có hạn (≤ 30 ngày)
│   └── compliance.yaml            # cấu hình compliance audit
├── tools/                         # scanner plugins (tool.env + run.sh)
├── scripts/
│   ├── resolve_app.py             # registry → tools/settings của app lúc chạy (+ kiểm tra danh tính repo)
│   ├── prepare-target.sh          # commit cần scan, range, vô hiệu hoá file suppress
│   ├── prepare-image-scan.sh      # kiểm tra artifact image (sha256)
│   ├── run-tool.sh, sbom.sh       # chạy plugin / sinh SBOM
│   ├── security_gate.py           # gate trung tâm (+ switches, metrics.json)
│   ├── generate_pipelines.py      # registry → file generated (+ --check)
│   ├── compliance_audit.py        # kiểm tra tuân thủ qua REST API
│   ├── defectdojo_import.py       # gửi report sang DefectDojo (tuỳ chọn)
│   ├── onboard_azure.py           # tạo pipeline + branch policy bằng az CLI
│   ├── configure_checks.py        # gắn Required template check
│   └── quickstart_azure.py        # dựng môi trường test bằng 1 lệnh (REST API, không cần git/az)
├── pipelines/                     # selftest, generate, compliance-audit
├── errors/                        # CỐ TÌNH để trống (thông báo lỗi của envelope)
├── examples/dev-01-pipeline/      # azure-pipelines.yml mẫu cho team app
├── examples/dev-01-smoke/         # code "cố tình có lỗi" để thử gate
├── examples/quickstart-app/       # app mẫu sạch cho quickstart
├── quickstart/azure-demo.yaml     # cấu hình quickstart (org, repo)
├── tests/                         # unit + integration tests (không cần Docker / mạng)
├── VERSION                        # version của envelope
└── docs/
```

## Tài liệu

| Bạn là | Đọc |
|---|---|
| Muốn thử nhanh trên một organization test | [docs/quickstart.md](docs/quickstart.md) (`scripts/quickstart_azure.py`) |
| Team ứng dụng | [docs/for-app-teams.md](docs/for-app-teams.md) |
| Security team, cài đặt lần đầu | [docs/setup-azure-devops.md](docs/setup-azure-devops.md) |
| Thêm app / thêm tool / vận hành | [docs/scaling.md](docs/scaling.md) |
| Ngưỡng, exception, kill switch, chống bypass | [docs/security-gates.md](docs/security-gates.md) |
| Image | [docs/image-scanning.md](docs/image-scanning.md) |
| Compliance audit | [docs/compliance.md](docs/compliance.md) |
| Required template check | [docs/required-template-check.md](docs/required-template-check.md) |
| Phát hành envelope (tag, nâng version) | [docs/releasing.md](docs/releasing.md) |
| Vì sao thiết kế như vậy | [docs/design-decisions.md](docs/design-decisions.md) |
| Windows, không có make | [docs/windows.md](docs/windows.md) |
| Self-hosted agent | [docs/self-hosted-agents.md](docs/self-hosted-agents.md) |
| Xem findings tập trung (DefectDojo) | [docs/defectdojo.md](docs/defectdojo.md) |
| Lỗi thường gặp | [docs/troubleshooting.md](docs/troubleshooting.md) |

## Bắt đầu nhanh

Thử nghiệm: `python scripts/quickstart_azure.py --apply` dựng toàn bộ trên organization test chỉ bằng PAT ([docs/quickstart.md](docs/quickstart.md)). Triển khai thật:


1. Sửa `security.project` và danh sách `apps` trong `apps/registry.yaml`, rồi chạy `python tasks.py generate && python tasks.py check`.
2. Push lên Azure Repos với tên `cisd-security`, default branch `main`, rồi tạo tag `v2` (xem [releasing.md](docs/releasing.md)).
3. Onboard từng app: `python scripts/onboard_azure.py --org https://dev.azure.com/<org> --app dev-01 --pipeline-reviewers <email nhóm security>` (xem trước), thêm `--apply` để thực thi.
4. Team app commit `apps/<app>/app-pipeline.yml` thành `azure-pipelines.yml` ở root repo của họ và thay phần build/deploy.
5. Gắn Required template check lên environment / service connection: `python scripts/configure_checks.py ...` ([hướng dẫn](docs/required-template-check.md)).
6. Tạo pipeline `pipelines/compliance-audit.yml` (chạy hằng ngày) và `pipelines/selftest.yml` (Build Validation của repo này).

## Phát triển

Không cần `make`. Cần Python ≥ 3.9 và PyYAML (`pip install -r scripts/requirements.txt`). Trên Windows, thay `python` bằng `py` ([docs/windows.md](docs/windows.md)).

```bash
python tasks.py generate   # sau khi sửa apps/registry.yaml hoặc thêm tool
python tasks.py check      # registry, tools, policies, exceptions, switches, file generated đồng bộ
python tasks.py test       # unit/integration tests (test bash tự skip trên Windows)
python tasks.py lint       # shellcheck (skip nếu chưa cài)
```

## Nguyên tắc thiết kế

- **Team app sở hữu build, Security sở hữu scan.** Pipeline của app chỉ truyền `appName`. Tool, settings, ngưỡng, exception và kill switch đều được đọc lúc chạy từ repo này. `appName` được đối chiếu với repo đang chạy, nên app này không mượn được cấu hình lỏng hơn của app khác.
- **Fail closed:** scanner lỗi, thiếu report, report hỏng, tool chưa có policy, app chưa đăng ký đều làm gate fail. Kill switch cũng không tắt được hành vi này.
- **Scan đúng thứ sẽ được merge / deploy:** PR gate scan `refs/pull/<id>/merge`; stage image scan đúng file image mà build publish (kiểm tra sha256), và deploy nên dùng lại chính file đó.
- **Không có đường bypass từ repo app:** file ignore của tool bị vô hiệu hoá, comment inline bị bỏ qua, biến môi trường bị tiêm vào bị ghi đè. Exception và switch chỉ khai báo được ở repo này, có người duyệt và có hạn.
- **Tin nhưng kiểm tra:** envelope không phải sandbox trước một người cố ý phá. Vì vậy có thêm PR gate do security sở hữu, required reviewer trên file pipeline, Required template check và compliance audit hằng ngày.
- **Pin mọi thứ:** app pin envelope theo tag; mỗi tool pin image. Gate từ chối `:latest`.
