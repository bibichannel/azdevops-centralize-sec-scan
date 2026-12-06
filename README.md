# cisd-security: scan bảo mật cho pipeline Azure DevOps

Repo này do Security team quản lý. Trong repo có các pipeline template dùng để scan code và container image của ứng dụng, gate quyết định một lần chạy có được đi tiếp hay không, và các cơ chế kiểm tra để biết chắc mọi pipeline của ứng dụng đều dùng chúng.

Team ứng dụng vẫn tự lo build và deploy. File `azure-pipelines.yml` của họ extends envelope template của repo này, và envelope thêm các stage bảo mật vào trước và sau các stage của team. Repo này quyết định tool nào chạy và gate chặt tới đâu ngay lúc pipeline chạy, nên file pipeline của team không đổi được hai điều đó.

## Cách hoạt động

### Các repo

![Pipeline của app extends envelope được pin theo tag; envelope nạp registry và policy từ main](docs/diagrams/ownership.svg)

Pipeline của app chỉ truyền một giá trị là `appName`. Mọi thứ còn lại lấy từ cisd-security, chia làm hai phần với cách quản lý phiên bản khác nhau:

- Template, module, script và định nghĩa scanner được pin theo tag (ví dụ `v2`). Thay đổi trên `main` chỉ tới được một app sau khi app đó chuyển sang tag mới hơn.
- Registry và policy (tool, ngưỡng, exception, kill switch) được đọc từ `main` ở mỗi lần chạy. Exception hay kill switch mới có hiệu lực ngay ở lần chạy sau, không cần sửa gì trong repo app.

### Một lần chạy pipeline

![security_source, rồi build của team app, rồi security_image, rồi deploy của team app](docs/diagrams/pipeline-run.svg)

`security_source` scan commit bằng Gitleaks, Semgrep và Trivy. Các stage build của team chỉ chạy khi stage này pass, dù team đặt `condition` hay `dependsOn` thế nào. Khi bước build publish image bằng `save-image`, `security_image` kiểm tra sha256 rồi scan đúng file đó và sinh SBOM. Các stage deploy chờ cả hai stage bảo mật.

### Các lớp kiểm soát ngoài pipeline

Envelope chỉ bảo vệ những pipeline có dùng nó, mà team app lại sửa được file pipeline của mình. Các lớp kiểm soát trong mục này do Security sở hữu, repo app không sửa được.

![Các lớp kiểm soát ở pull request, lúc chạy pipeline, lúc deploy, và theo lịch hằng ngày, hằng tuần](docs/diagrams/protection-layers.svg)

| Lớp | Chặn cái gì | Ai sở hữu YAML |
|---|---|---|
| Envelope (`templates/envelope.yml`) | Build và deploy khi code hoặc image có lỗi bảo mật | Security (template), team app (các stage build và deploy) |
| `sec-<app>-pr` + Build Validation | Merge vào default branch | Security |
| Required reviewer trên `/azure-pipelines.yml` | Sửa pipeline mà không có Security duyệt | Security (branch policy) |
| Required template check | Deploy từ pipeline không extends envelope | Security (check trên resource) |
| Compliance audit | Không chặn trực tiếp; báo cáo drift, repo chưa onboard và envelope phiên bản cũ | Security |
| `sec-<app>-ci` (`pipeline: managed`) | Không chặn trực tiếp; scan push cho app chưa có pipeline riêng | Security |

## Bộ tool mặc định

| Tool | Mục đích | Gate mặc định |
|---|---|---|
| Gitleaks | Secret trong git history | Có secret là fail |
| Semgrep | SAST | `ERROR` thì fail, `WARNING` thì cảnh báo |
| Trivy | Dependency (SCA) | `CRITICAL` thì fail, `HIGH` thì cảnh báo |
| Checkov (tuỳ chọn) | Cấu hình IaC sai, qua plugin SARIF | Chỉ cảnh báo |
| Trivy image | CVE và secret trong container image | `CRITICAL` đã có bản vá, hoặc có secret, thì fail |
| SBOM (Trivy CycloneDX) | Danh sách thành phần của repo và image | Không gate, publish cùng report |

## Cấu trúc thư mục

```
cisd-security/
├── templates/
│   ├── envelope.yml               # template mọi pipeline của app phải extends
│   └── security-scan.yml          # template cho các pipeline do Security sở hữu (pr / full / ci)
├── modules/                       # các phần của envelope, dùng chung với security-scan.yml
│   ├── source-scan-job.yml        # job scan source và gate
│   ├── image-scan-job.yml         # job scan image, SBOM và gate
│   ├── vars.yml                   # biến của job bảo mật (xoá env bị tiêm vào)
│   ├── steps/resolve.yml          # đọc registry và switch lúc chạy
│   ├── steps/gate.yml             # gate và publish report
│   ├── steps/save-image.yml       # team app dùng: lưu image thành artifact
│   └── generated/*-tools.yml      # sinh tự động: mỗi scanner một step
├── apps/
│   ├── registry.yaml              # danh sách app, scan gì, có bắt buộc image không
│   └── <app>/                     # sinh tự động: security-pr/full(/ci).yml, app-pipeline.yml (starter)
├── policies/
│   ├── security-gates.yaml        # ngưỡng của từng tool
│   ├── repos/<app>.yaml           # override theo app
│   ├── exceptions.yaml, exceptions/<app>.yaml   # exception, tối đa 90 ngày
│   ├── switches.yaml              # kill switch, tối đa 30 ngày
│   └── compliance.yaml            # cấu hình compliance audit
├── tools/                         # plugin scanner (tool.env + run.sh)
├── scripts/
│   ├── resolve_app.py             # xác định tool và settings của app lúc chạy, kiểm tra danh tính repo
│   ├── prepare-target.sh          # commit cần scan, phạm vi commit, gỡ file suppress
│   ├── prepare-image-scan.sh      # kiểm tra artifact image (sha256)
│   ├── run-tool.sh, sbom.sh       # chạy plugin / sinh SBOM
│   ├── security_gate.py           # gate (kèm switch và metrics.json)
│   ├── generate_pipelines.py      # từ registry sinh ra các file (--check để kiểm tra)
│   ├── compliance_audit.py        # kiểm tra tuân thủ qua REST API
│   ├── onboard_azure.py           # tạo pipeline và branch policy bằng az CLI
│   ├── configure_checks.py        # gắn Required template check
│   └── quickstart_azure.py        # dựng môi trường test bằng một lệnh (REST API, không cần git hay az)
├── pipelines/                     # selftest, generate, compliance-audit
├── errors/                        # cố ý để trống (thông báo lỗi của envelope)
├── examples/dev-01-pipeline/      # azure-pipelines.yml mẫu cho team app
├── examples/dev-01-smoke/         # code cố ý có lỗi để thử gate
├── examples/quickstart-app/       # app mẫu sạch dùng cho quickstart
├── quickstart/azure-demo.yaml     # cấu hình quickstart (organization, repo)
├── tests/                         # unit test và integration test (không cần Docker hay mạng)
├── VERSION                        # phiên bản envelope
└── docs/
```

## Tài liệu

Nên đọc theo thứ tự này, vì tài liệu sau dùng các khái niệm mà tài liệu trước đã giới thiệu. Thời gian đọc chỉ là ước lượng.

![Thứ tự đọc: vì sao, chạy thử, team app, luật của gate, triển khai thật, vận hành](docs/diagrams/reading-order.svg)

### 1. Vì sao có project này

README này mô tả mô hình. [design-decisions.md](docs/design-decisions.md) (khoảng 10 phút) ghi lại lý do phía sau. ADR-5 giải thích vì sao envelope thay cho mô hình Security sở hữu pipeline của từng app, ADR-6 vì sao cấu hình lấy từ `main` còn code đi theo tag, ADR-1 vì sao mọi scanner chạy trong một job, và ADR-7 vì sao cần kill switch.

### 2. Chạy thử trên organization test

[quickstart.md](docs/quickstart.md) (khoảng 6 phút) dựng toàn bộ mô hình trên một organization test bằng một lệnh. Script tạo một pull request chứa code cố ý có lỗi, để bạn thấy gate chặn merge và một lần chạy sạch đi tới bước deploy. Nếu dùng agent riêng, đọc [self-hosted-agents.md](docs/self-hosted-agents.md) trước. Nếu làm việc trên Windows không có `make`, xem [windows.md](docs/windows.md).

### 3. Team app cần làm gì

[for-app-teams.md](docs/for-app-teams.md) (khoảng 5 phút) là tài liệu gửi cho từng team app: cách extends envelope, quy tắc cho các stage của họ và cách xử lý khi gate fail. [image-scanning.md](docs/image-scanning.md) (khoảng 2 phút) đi theo một image từ `docker build` tới artifact đã scan được đem đi deploy.

### 4. Luật của gate

[security-gates.md](docs/security-gates.md) (khoảng 8 phút) nói về severity và ngưỡng, chế độ audit và enforce, phạm vi của từng chế độ scan, exception, kill switch, và cách xử lý từng kiểu bypass đã biết. [tools/README.md](tools/README.md) (khoảng 4 phút) mô tả contract của plugin, dùng khi bạn thêm scanner.

### 5. Triển khai thật

[setup-azure-devops.md](docs/setup-azure-devops.md) (khoảng 8 phút) đi qua registry, các pipeline do Security sở hữu, quyền, branch policy, cách bảo vệ chính repo này và trường hợp app nằm ở project khác. [required-template-check.md](docs/required-template-check.md) (khoảng 3 phút) chặn deploy từ pipeline không dùng envelope. [compliance.md](docs/compliance.md) (khoảng 5 phút) cài đặt audit hằng ngày, báo cáo drift và repo chưa đăng ký.

### 6. Vận hành

[scaling.md](docs/scaling.md) (khoảng 5 phút) hướng dẫn onboard thêm app, thêm tool và đặt settings theo app. [releasing.md](docs/releasing.md) (khoảng 3 phút) giải thích cách phát hành phiên bản envelope mới mà không làm hỏng các pipeline đang chạy. [troubleshooting.md](docs/troubleshooting.md) liệt kê các thông báo lỗi và cách sửa.

### Nếu chỉ cần một phần

| Bạn là | Đọc |
|---|---|
| Developer của team app | [for-app-teams.md](docs/for-app-teams.md), và [troubleshooting.md](docs/troubleshooting.md) khi run bị fail |
| Đang đánh giá project trên organization test | README này, rồi [quickstart.md](docs/quickstart.md) |
| Triển khai cho cả tổ chức | Mục 1 tới 6 theo thứ tự |
| Review kiến trúc | README này, [design-decisions.md](docs/design-decisions.md) và bảng chống bypass trong [security-gates.md](docs/security-gates.md) |

Các trang tra cứu khác: [policies/repos/README.md](policies/repos/README.md) (override theo app), [policies/exceptions/README.md](policies/exceptions/README.md) (exception theo app), [examples/dev-01-smoke/README.md](examples/dev-01-smoke/README.md) (smoke test), [docs/diagrams/README.md](docs/diagrams/README.md) (sửa sơ đồ).

## Bắt đầu nhanh

Để chạy thử, dùng `python scripts/quickstart_azure.py --apply`. Lệnh này dựng mọi thứ trên một organization test chỉ với một PAT ([docs/quickstart.md](docs/quickstart.md)). Khi triển khai thật:

1. Sửa `security.project` và danh sách `apps` trong `apps/registry.yaml`, rồi chạy `python tasks.py generate && python tasks.py check`.
2. Push lên Azure Repos với tên `cisd-security`, default branch là `main`, rồi tạo tag `v2` (xem [releasing.md](docs/releasing.md)).
3. Onboard từng app bằng `python scripts/onboard_azure.py --org https://dev.azure.com/<org> --app dev-01 --pipeline-reviewers <email nhóm security>`. Lệnh này chỉ in ra những gì sẽ thay đổi; thêm `--apply` để thực hiện.
4. Team app commit `apps/<app>/app-pipeline.yml` thành `azure-pipelines.yml` ở thư mục gốc repo của họ, rồi thay các stage build và deploy.
5. Gắn Required template check lên environment và service connection bằng `python scripts/configure_checks.py ...` ([hướng dẫn](docs/required-template-check.md)).
6. Tạo pipeline từ `pipelines/compliance-audit.yml` (chạy hằng ngày) và `pipelines/selftest.yml` (Build Validation cho repo này).

## Phát triển

Không cần `make`. Cần Python 3.9 trở lên và PyYAML (`pip install -r scripts/requirements.txt`). Trên Windows, dùng `py` thay cho `python` ([docs/windows.md](docs/windows.md)).

```bash
python tasks.py generate   # sau khi sửa apps/registry.yaml hoặc thêm tool
python tasks.py check      # registry, tools, policies, exceptions, switches, file sinh tự động có đồng bộ không
python tasks.py test       # unit test và integration test (test bash tự bỏ qua trên Windows)
python tasks.py lint       # shellcheck (bỏ qua nếu chưa cài)
```

## Nguyên tắc thiết kế

- Team app lo build, Security lo scan. Pipeline của app chỉ truyền `appName`; tool, settings, ngưỡng, exception và kill switch đều đọc từ repo này lúc chạy. `appName` được đối chiếu với repo đang chạy, nên app này không dùng được cấu hình lỏng hơn của app khác.
- Gate fail closed. Scanner lỗi, report bị thiếu hoặc hỏng, tool chưa có policy hay app chưa đăng ký đều làm gate fail, và kill switch không thay đổi được điều này.
- Scan đúng thứ sẽ được merge hoặc deploy. PR gate scan `refs/pull/<id>/merge`. Stage image scan đúng file image mà bước build đã publish (có kiểm tra sha256), và bước deploy nên dùng lại chính file đó.
- Repo app không tắt được việc scan. File ignore của tool bị gỡ trước khi scan, comment suppress inline bị bỏ qua, biến môi trường bị tiêm vào bị ghi đè. Exception và switch chỉ khai báo được trong repo này, kèm người duyệt và ngày hết hạn.
- Envelope không ngăn được người cố ý phá và có đủ quyền để làm việc đó. Trường hợp này do PR gate của Security, required reviewer trên file pipeline, Required template check và compliance audit hằng ngày đảm nhận.
- Mọi phiên bản đều được pin. App pin envelope theo tag, mỗi tool pin image của nó, và gate từ chối `:latest`.
