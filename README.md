# cicd-security: scan bảo mật cho pipeline Azure DevOps

Repo này do team Security quản lý. Mục đích là mọi ứng dụng trong công ty đều được kiểm tra bảo mật trước khi build và trước khi deploy, mà team ứng dụng không phải tự cài đặt công cụ scan.

Repo gồm ba phần:

- Các template cho pipeline. Template tự thêm bước scan code và scan container image vào pipeline của ứng dụng.
- Gate. Gate đọc kết quả scan và quyết định pipeline được chạy tiếp hay phải dừng.
- Các cơ chế kiểm tra. Chúng giúp team Security biết chắc mọi pipeline đều dùng template, và không ai lén bỏ bước scan.

Nếu bạn chưa quen với các từ như pipeline, stage, template hay gate, hãy xem [trang thuật ngữ](docs/glossary.md) trước.

## Cách hoạt động

### Ai làm gì

Team ứng dụng (gọi tắt là team app) vẫn tự viết các bước build và deploy của mình. Điểm khác duy nhất là file `azure-pipelines.yml` của họ phải `extends` một template của repo này, gọi là envelope. Envelope bọc quanh phần của team app. Nó tự thêm một bước scan trước khi build, và một bước scan nữa trước khi deploy.

Team app không cần biết công cụ scan nào đang chạy, và cũng không đổi được điều đó. Repo cicd-security quyết định chạy công cụ nào và chặn ở mức lỗi nào.

### Hai loại nội dung trong repo cicd-security

![Pipeline của app extends envelope được pin theo tag; envelope nạp registry và policy từ main](docs/diagrams/ownership.svg)

Khi viết pipeline, team app chỉ cần khai báo một thông tin: tên app (`appName`). Mọi thứ khác do repo cicd-security cung cấp. Những thứ này chia làm hai loại, và mỗi loại được cập nhật theo một cách riêng.

Loại thứ nhất là code dùng để scan: template, module, script và cấu hình của từng công cụ scan. App luôn dùng một phiên bản cố định của phần này, được đánh dấu bằng một tag, ví dụ `v2`. Có thể hiểu tag là một bản chụp của repo tại một thời điểm. Khi team Security sửa code trên nhánh `main`, các app đang dùng `v2` vẫn chạy code cũ. App chỉ nhận thay đổi khi team app chủ động chuyển sang tag mới hơn, ví dụ `v3`. Nhờ vậy, một lần sửa của team Security không thể bất ngờ làm hỏng pipeline của app.

Loại thứ hai là các thiết lập, gồm registry và policy. Registry là danh sách các app được quản lý. Policy quy định dùng công cụ scan nào, mức lỗi nào thì chặn, app nào được miễn lỗi nào (exception), và có tạm nới việc chặn hay không (kill switch). Phần này không đi theo tag. Mỗi lần pipeline chạy, nó đọc bản mới nhất trên nhánh `main`. Ví dụ, khi team Security thêm một exception cho app, ngay lần chạy kế tiếp app đã được miễn lỗi đó, team app không phải sửa gì trong repo của mình.

### Một lần chạy pipeline

![security_source, rồi build của team app, rồi security_image, rồi deploy của team app](docs/diagrams/pipeline-run.svg)

Một lần chạy đi qua bốn bước theo thứ tự:

1. `security_source` scan code của commit đang chạy. Bước này dùng ba công cụ: Gitleaks tìm mật khẩu hoặc token bị commit vào code, Semgrep tìm lỗi bảo mật trong code, Trivy tìm thư viện có lỗ hổng đã biết.
2. Nếu bước 1 pass, các stage build của team app mới được chạy. Điều này luôn đúng, kể cả khi team app tự đặt `condition` hay `dependsOn` khác.
3. Nếu team app build container image và lưu nó bằng module `save-image`, `security_image` sẽ scan chính file image đó. Trước khi scan, nó kiểm tra mã sha256 để chắc file không bị thay. Bước này cũng sinh SBOM, tức danh sách mọi thành phần có trong image.
4. Các stage deploy của team app chỉ chạy khi cả hai bước scan đều pass.

### Các lớp kiểm soát bên ngoài pipeline

Envelope chỉ bảo vệ được những pipeline có dùng nó. Nhưng team app có quyền sửa file pipeline của mình, nên về lý thuyết họ có thể bỏ envelope đi. Vì vậy cần thêm các lớp kiểm soát nằm ngoài repo app. Team app không sửa được các lớp này.

![Các lớp kiểm soát ở pull request, lúc chạy pipeline, lúc deploy, và theo lịch hằng ngày, hằng tuần](docs/diagrams/protection-layers.svg)

| Lớp kiểm soát | Nó làm gì | Ai quản lý |
|---|---|---|
| Envelope (`templates/envelope.yml`) | Chặn build và deploy khi code hoặc image có lỗi bảo mật | Team Security quản lý template. Team app quản lý các stage build và deploy bên trong |
| PR gate `sec-<app>-pr` | Chạy cho mỗi pull request vào nhánh chính của app. Nếu có lỗi, PR không gộp được | Team Security |
| Required reviewer trên `/azure-pipelines.yml` | Mọi thay đổi file pipeline của app phải được team Security duyệt | Team Security, qua branch policy |
| Required template check | Chặn việc deploy từ một pipeline không dùng envelope | Team Security, gắn lên environment và service connection |
| Compliance audit | Không chặn. Chạy hằng ngày và báo các app dùng sai cách, repo chưa được đăng ký, hoặc app còn dùng envelope bản cũ | Team Security |
| `sec-<app>-ci` (`pipeline: managed`) | Không chặn. Scan mỗi lần push cho các app chưa có pipeline riêng | Team Security |

## Các công cụ scan mặc định

| Công cụ | Tìm gì | Khi nào chặn |
|---|---|---|
| Gitleaks | Mật khẩu, token bị commit vào git | Tìm thấy là chặn |
| Semgrep | Lỗi bảo mật trong code (SAST) | Lỗi mức `ERROR` thì chặn. Mức `WARNING` chỉ cảnh báo |
| Trivy | Thư viện có lỗ hổng đã biết (SCA) | Lỗ hổng `CRITICAL` thì chặn. `HIGH` chỉ cảnh báo |
| Checkov (tuỳ chọn) | Cấu hình hạ tầng viết sai, ví dụ Terraform | Chỉ cảnh báo |
| Trivy image | Lỗ hổng và secret trong container image | Chặn khi có lỗ hổng `CRITICAL` đã có bản vá, hoặc khi có secret |
| SBOM (Trivy CycloneDX) | Lập danh sách thành phần của code và image | Không chặn. Danh sách được lưu cùng report |

## Cấu trúc thư mục

```
cicd-security/
├── templates/
│   ├── envelope.yml               # template mọi pipeline của app phải extends
│   └── security-scan.yml          # template cho các pipeline do Security sở hữu (pr / full / ci)
├── modules/                       # các phần của envelope, dùng chung với security-scan.yml
│   ├── source-scan-job.yml        # job scan code và gate
│   ├── image-scan-job.yml         # job scan image, SBOM và gate
│   ├── vars.yml                   # biến của job bảo mật (ghi đè biến lạ từ pipeline của app)
│   ├── steps/resolve.yml          # đọc registry và kill switch lúc chạy
│   ├── steps/gate.yml             # gate và publish report
│   ├── steps/save-image.yml       # team app dùng để lưu image thành artifact
│   └── generated/*-tools.yml      # sinh tự động: mỗi công cụ scan một step
├── apps/
│   ├── registry.yaml              # danh sách app, scan gì, có bắt buộc image không
│   └── <app>/                     # sinh tự động: security-pr/full(/ci).yml, app-pipeline.yml (file mẫu)
├── policies/
│   ├── security-gates.yaml        # mức chặn của từng công cụ
│   ├── repos/<app>.yaml           # thiết lập riêng cho từng app
│   ├── exceptions.yaml, exceptions/<app>.yaml   # exception, tối đa 90 ngày
│   ├── switches.yaml              # kill switch, tối đa 30 ngày
│   └── compliance.yaml            # cấu hình compliance audit
├── tools/                         # mỗi công cụ scan là một thư mục (tool.env + run.sh)
├── scripts/
│   ├── resolve_app.py             # chọn công cụ và thiết lập cho app lúc chạy, kiểm tra đúng repo
│   ├── prepare-target.sh          # chọn commit cần scan, gỡ các file ignore của app
│   ├── prepare-image-scan.sh      # kiểm tra file image (sha256)
│   ├── run-tool.sh, sbom.sh       # chạy một công cụ scan / sinh SBOM
│   ├── security_gate.py           # gate (kèm kill switch và metrics.json)
│   ├── generate_pipelines.py      # sinh file từ registry (--check để kiểm tra)
│   ├── compliance_audit.py        # compliance audit qua REST API
│   ├── onboard_azure.py           # tạo pipeline và branch policy bằng az CLI
│   ├── configure_checks.py        # gắn Required template check
│   └── quickstart_azure.py        # dựng môi trường test bằng một lệnh
├── pipelines/                     # selftest, generate, compliance-audit
├── errors/                        # cố ý để trống (dùng cho thông báo lỗi của envelope)
├── examples/dev-01-pipeline/      # azure-pipelines.yml mẫu cho team app
├── examples/dev-01-smoke/         # code cố ý có lỗi để thử gate
├── examples/quickstart-app/       # app mẫu không có lỗi, dùng cho quickstart
├── quickstart/azure-demo.yaml     # cấu hình quickstart (organization, repo)
├── tests/                         # test, không cần Docker hay mạng
├── VERSION                        # phiên bản envelope
└── docs/
```

## Tài liệu

Nên đọc theo thứ tự dưới đây, vì trang sau dùng lại khái niệm của trang trước. Thời gian đọc chỉ là ước lượng.

![Thứ tự đọc: vì sao, chạy thử, team app, luật của gate, triển khai thật, vận hành](docs/diagrams/reading-order.svg)

### 0. Thuật ngữ

[glossary.md](docs/glossary.md) (khoảng 5 phút) giải thích ngắn gọn các từ dùng trong tài liệu.

### 1. Vì sao project được thiết kế như vậy

README này mô tả mô hình chung. [design-decisions.md](docs/design-decisions.md) (khoảng 10 phút) ghi lại lý do của từng quyết định quan trọng.

### 2. Chạy thử trên organization test

[quickstart.md](docs/quickstart.md) (khoảng 6 phút) dựng toàn bộ mô hình trên một organization test bằng một lệnh. Script tạo sẵn một pull request chứa code có lỗi, để bạn thấy gate chặn việc gộp code. Nó cũng chạy một lần không có lỗi, để bạn thấy pipeline đi hết tới bước deploy. Nếu dùng máy agent của riêng bạn, đọc [self-hosted-agents.md](docs/self-hosted-agents.md) trước. Nếu làm việc trên Windows, xem [windows.md](docs/windows.md).

### 3. Team app cần làm gì

[for-app-teams.md](docs/for-app-teams.md) (khoảng 5 phút) là tài liệu gửi cho từng team app. Nó hướng dẫn cách dùng envelope, các quy tắc khi viết stage, và cần làm gì khi gate báo lỗi. [image-scanning.md](docs/image-scanning.md) (khoảng 2 phút) theo chân một container image từ lúc build tới lúc deploy.

### 4. Luật của gate

[security-gates.md](docs/security-gates.md) (khoảng 8 phút) giải thích khi nào gate chặn, cách xin exception, cách dùng kill switch, và cách project chống lại các mẹo lách scan. [tools/README.md](tools/README.md) (khoảng 4 phút) dành cho người muốn thêm công cụ scan mới.

### 5. Triển khai thật

[setup-azure-devops.md](docs/setup-azure-devops.md) (khoảng 8 phút) hướng dẫn cài đặt trên Azure DevOps từng bước: đăng ký app, tạo pipeline, cấp quyền, đặt branch policy, và bảo vệ chính repo cicd-security. [required-template-check.md](docs/required-template-check.md) (khoảng 3 phút) chặn việc deploy từ pipeline không dùng envelope. [compliance.md](docs/compliance.md) (khoảng 5 phút) cài đặt bước kiểm tra hằng ngày.

### 6. Vận hành

[scaling.md](docs/scaling.md) (khoảng 5 phút) hướng dẫn thêm app, thêm công cụ scan và đặt thiết lập riêng cho từng app. [releasing.md](docs/releasing.md) (khoảng 3 phút) giải thích cách phát hành phiên bản envelope mới mà không làm hỏng pipeline đang chạy. [troubleshooting.md](docs/troubleshooting.md) liệt kê các thông báo lỗi và cách sửa.

### Nếu bạn chỉ cần một phần

| Bạn là | Nên đọc |
|---|---|
| Developer trong team app | [for-app-teams.md](docs/for-app-teams.md), và [troubleshooting.md](docs/troubleshooting.md) khi pipeline báo lỗi |
| Người đang đánh giá project | README này, rồi [quickstart.md](docs/quickstart.md) |
| Người triển khai cho cả công ty | Mục 0 tới 6 theo thứ tự |
| Người review kiến trúc | README này, [design-decisions.md](docs/design-decisions.md), và bảng chống lách scan trong [security-gates.md](docs/security-gates.md) |

Các trang tra cứu khác: [policies/repos/README.md](policies/repos/README.md) (thiết lập riêng cho từng app), [policies/exceptions/README.md](policies/exceptions/README.md) (exception cho từng app), [examples/dev-01-smoke/README.md](examples/dev-01-smoke/README.md) (code mẫu có lỗi), [docs/diagrams/README.md](docs/diagrams/README.md) (cách sửa sơ đồ).

## Bắt đầu nhanh

Muốn chạy thử, dùng lệnh `python scripts/quickstart_azure.py --apply`. Lệnh này dựng mọi thứ trên một organization test, chỉ cần một PAT. Chi tiết trong [docs/quickstart.md](docs/quickstart.md).

Khi triển khai thật, làm theo các bước sau:

1. Mở `apps/registry.yaml`. Sửa `security.project` thành project chứa repo cicd-security, và liệt kê các app trong `apps`. Sau đó chạy `python tasks.py generate && python tasks.py check`.
2. Đẩy repo lên Azure Repos với tên `cicd-security`, nhánh mặc định là `main`. Tạo tag `v2` (xem [releasing.md](docs/releasing.md)).
3. Đăng ký từng app trên Azure DevOps bằng lệnh `python scripts/onboard_azure.py --org https://dev.azure.com/<org> --app dev-01 --pipeline-reviewers <email nhóm security>`. Lệnh này chỉ in ra những gì sẽ thay đổi. Thêm `--apply` để thực hiện thật.
4. Gửi file `apps/<app>/app-pipeline.yml` cho team app. Họ lưu nó thành `azure-pipelines.yml` ở thư mục gốc repo của họ, rồi thay phần build và deploy mẫu bằng của họ.
5. Gắn Required template check lên environment và service connection bằng `python scripts/configure_checks.py ...` ([hướng dẫn](docs/required-template-check.md)).
6. Tạo hai pipeline: một từ `pipelines/compliance-audit.yml` (chạy hằng ngày), một từ `pipelines/selftest.yml` (kiểm tra mỗi PR vào repo này).

## Phát triển

Không cần `make`. Cần Python 3.9 trở lên và thư viện PyYAML (`pip install -r scripts/requirements.txt`). Trên Windows, dùng `py` thay cho `python` ([docs/windows.md](docs/windows.md)).

```bash
python tasks.py generate   # chạy sau khi sửa apps/registry.yaml hoặc thêm công cụ scan
python tasks.py check      # kiểm tra registry, policy, exception, kill switch và các file sinh tự động
python tasks.py test       # chạy test (test cần bash tự bỏ qua trên Windows)
python tasks.py lint       # chạy shellcheck (bỏ qua nếu máy chưa cài)
```

## Nguyên tắc thiết kế

- Team app lo build, team Security lo scan. Pipeline của app chỉ khai báo `appName`. Mọi thứ khác (công cụ, thiết lập, mức chặn, exception, kill switch) được đọc từ repo này lúc chạy. Hệ thống còn kiểm tra `appName` có khớp với repo đang chạy không. Nhờ vậy một app không thể khai báo tên của app khác để được chặn lỏng hơn.
- Khi có nghi ngờ thì chặn (fail closed). Gate fail khi một công cụ scan bị lỗi, khi report bị thiếu hoặc hỏng, khi một công cụ chưa có policy, hoặc khi app chưa được đăng ký. Kill switch không tắt được hành vi này.
- Scan đúng thứ sẽ được gộp hoặc deploy. Với PR, hệ thống scan commit tạm mà Azure tạo ra khi gộp thử PR (`refs/pull/<id>/merge`), tức là đúng code sẽ có trên `main` sau khi gộp. Với image, hệ thống scan đúng file image mà bước build đã lưu, có kiểm tra sha256. Bước deploy nên dùng lại chính file đó.
- Repo app không tắt được việc scan. Các file ignore của công cụ scan trong repo app bị gỡ trước khi scan. Comment kiểu `nosemgrep` bị bỏ qua. Biến môi trường mà pipeline của app đặt vào bị ghi đè. Exception và kill switch chỉ khai báo được trong repo này, phải có người duyệt và ngày hết hạn.
- Envelope không ngăn được một người cố ý phá mà lại có quyền quản trị. Trường hợp đó do các lớp khác lo: PR gate của team Security, required reviewer trên file pipeline, Required template check và compliance audit hằng ngày.
- Mọi phiên bản đều cố định. App dùng envelope theo tag. Mỗi công cụ scan dùng một phiên bản image cố định. Gate từ chối image có tag `:latest`, vì tag này có thể trỏ sang phiên bản khác bất kỳ lúc nào.
