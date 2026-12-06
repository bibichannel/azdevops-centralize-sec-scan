# Cài đặt trên Azure DevOps từng bước

Trang này dành cho người triển khai hệ thống cho cả công ty. Nó đi qua mọi bước cần làm trên Azure DevOps. Nếu chỉ muốn thử nhanh, dùng [quickstart.md](quickstart.md).

Giả định bạn có một organization Azure DevOps. Repo cicd-security và repo của các app có thể nằm chung một project hoặc ở các project khác nhau (xem mục 10).

Nên làm theo thứ tự này:

1. Đưa repo cicd-security lên Azure Repos (mục 1).
2. Khai báo các app trong registry (mục 2).
3. Bảo vệ repo cicd-security (mục 6). Làm sớm để không ai sửa được repo trong lúc bạn cài đặt.
4. Đăng ký từng app: tạo pipeline, cấp quyền, đặt branch policy (mục 3 tới 5).
5. Cài pipeline cho app (mục 7).
6. Gắn Required template check (mục 8).
7. Cài compliance audit (mục 9).
8. Kiểm tra toàn bộ (mục 11).

## 1. Đưa cicd-security lên Azure Repos

```bash
git remote add origin https://dev.azure.com/<org>/<project>/_git/cicd-security
git push -u origin main
git tag v2 && git push origin v2          # phiên bản envelope đầu tiên (xem releasing.md)
```

- Nhánh mặc định phải là `main`. Các pipeline của team Security và các thiết lập (registry, policy, kill switch) luôn được đọc từ nhánh này.
- Pipeline của app dùng envelope theo tag (`refs/tags/v2`), không theo nhánh.

## 2. Khai báo app trong registry

Mở `apps/registry.yaml` và sửa:

- `security.project`: project chứa repo cicd-security.
- `defaults.project`: project mặc định của các app.
- Danh sách `apps`. Với mỗi app, chọn `pipeline: envelope` nếu team đã có pipeline riêng, hoặc `pipeline: managed` nếu chưa. Đặt `image.required` nếu app bắt buộc có container image.

Sau đó chạy:

```bash
python tasks.py generate   # sinh apps/<app>/security-*.yml, apps/<app>/app-pipeline.yml, modules/generated/
python tasks.py check
```

Commit cả các file vừa được sinh ra. Không sửa tay các file trong `apps/<app>/` và `modules/generated/`, vì lần `generate` sau sẽ ghi đè.

## 3. Tạo pipeline của team Security và branch policy

Có hai cách.

Cách 1 là dùng script. Cần cài `az` CLI và extension `azure-devops`.

```bash
python scripts/onboard_azure.py --org https://dev.azure.com/<org> --app dev-01 \
    --pipeline-reviewers security-team@<company>              # xem trước
python scripts/onboard_azure.py ... --apply                     # thực hiện
```

Script tạo các thứ sau:

- Pipeline `sec-<app>-pr` và gắn nó làm Build Validation cho nhánh chính của app.
- Pipeline `sec-<app>-full`.
- Pipeline `sec-<app>-ci`, chỉ cho app `managed`.
- Required reviewer trên `/azure-pipelines.yml`, chỉ cho app `envelope`.

Cuối output là danh sách việc bạn còn phải làm bằng tay.

Cách 2 là làm bằng tay. Vào **Pipelines → New pipeline → Azure Repos Git → cicd-security → Existing Azure Pipelines YAML file**. Đặt pipeline trong thư mục `\security\<app>`. Chọn **Save**, không chọn Run.

| Pipeline | File | Đặt ở project nào | Khi nào cần |
|---|---|---|---|
| `sec-<app>-pr` | `/apps/<app>/security-pr.yml` | Project của app | Mọi app |
| `sec-<app>-full` | `/apps/<app>/security-full.yml` | Project của cicd-security | Mọi app |
| `sec-<app>-ci` | `/apps/<app>/security-ci.yml` | Project của cicd-security | App `pipeline: managed` |

Ngoài ra cần tạo một lần, trong project của cicd-security:

- `cicd-security-selftest` từ `/pipelines/selftest.yml`.
- `cicd-security-compliance` từ `/pipelines/compliance-audit.yml`.
- `cicd-security-generate` từ `/pipelines/generate.yml`, chỉ khi cần (xem [windows.md](windows.md)).

## 4. Quyền

Mỗi project có một tài khoản build service để chạy pipeline. Tài khoản này cần quyền đọc đúng repo:

| Tài khoản | Quyền | Để làm gì |
|---|---|---|
| `<project app> Build Service (<org>)` | **Read** trên repo `cicd-security` | Pipeline của app tải envelope và module. Job bảo mật đọc thiết lập từ `main`. `sec-<app>-pr` đọc file YAML |
| `<project app> Build Service (<org>)` | **Read** trên repo app | Checkout code (thường đã có sẵn) |
| `<project security> Build Service (<org>)` | **Read** trên repo app | `sec-<app>-full` và `-ci` checkout code của app |
| `<project security> Build Service (<org>)` | Read code, View builds, View build pipeline (có thể thêm Queue builds) trên các project được kiểm tra | Compliance audit ([compliance.md](compliance.md)) |

Một số lưu ý:

- Giữ tuỳ chọn *Limit job authorization scope* ở trạng thái bật. Tuỳ chọn này giới hạn pipeline chỉ thấy project của nó. Cấp quyền rõ ràng như bảng trên khi cần.
- Đọc repo ở project khác cần thêm một quyền. Chỉ quyền Read trên repo là chưa đủ. Tài khoản còn cần quyền *View project-level information* trên project chứa repo, nếu không git sẽ báo `TF401019 ... does not exist or you do not have permissions`. Cách đơn giản là thêm `<project chứa pipeline> Build Service (<org>)` vào nhóm **Readers** của project kia. Cách chặt hơn, giống `quickstart_azure.py` đang làm, là chỉ cấp *View project-level information* và Read trên đúng repo đó.
- Nếu *Limit job authorization scope* đang tắt, pipeline chạy bằng tài khoản `Project Collection Build Service (<org>)`. Khi đó cấp quyền cho tài khoản này thay vì build service của project.
- Lần chạy đầu tiên, mỗi pipeline sẽ dừng với thông báo *"This pipeline needs permission to access a resource"*. Bấm **View → Permit**. Pipeline của team Security cần được phép dùng repo app. Pipeline của app cần được phép dùng repo `cicd-security`. Với `sec-<app>-pr`, bấm Permit ở lần chạy đầu do PR kích hoạt, hoặc thêm pipeline vào **Project settings → Repositories → <repo> → Security → Pipeline permissions**.
- Giữ bật tuỳ chọn *Protect access to repositories in YAML pipelines*.

## 5. Branch policy trên nhánh chính của app

Script ở mục 3 đã tạo sẵn hai policy. Nếu làm bằng tay, vào **Repos → Branches → `main` → Branch policies**:

- Ở **Build Validation**, bấm **+**. Chọn pipeline `sec-<app>-pr`, Trigger **Automatic**, Policy requirement **Required**, Build expiration **Immediately when main is updated**, Display name `Security gate`.
- Ở **Automatically included reviewers**, bấm **+** (chỉ cho app `envelope`). Chọn nhóm Security, **Required**, Path filter `/azure-pipelines.yml`, message "Pipeline changes need Security team approval".
- Nên bật thêm: số người duyệt tối thiểu, và giới hạn kiểu gộp PR.

Sau bước này, không ai đẩy thẳng code lên `main` được nữa. Mọi thay đổi phải qua PR và qua *Security gate*.

## 6. Bảo vệ chính cicd-security

Repo cicd-security quyết định mọi thứ. Nếu người ngoài team Security sửa được repo này, mọi lớp bảo vệ khác đều vô nghĩa. Hãy làm các việc sau:

1. Đặt branch policy trên `main`:
   - Cần ít nhất 2 người duyệt. Không cho người đẩy code tự duyệt. Huỷ phiếu duyệt khi có code mới được đẩy lên.
   - Tự động thêm nhóm *Security Team* làm người duyệt bắt buộc cho toàn repo.
   - Đặt `cicd-security-selftest` làm Build Validation bắt buộc. Pipeline này chặn các lỗi như: registry hoặc policy viết sai, exception quá 90 ngày, kill switch quá 30 ngày, công cụ chưa có policy, file sinh tự động không khớp, template trỏ tới file không tồn tại, test fail.
2. Quyền trên repo: developer chỉ có **Read**. Chỉ team Security có quyền Contribute, **Create tag** và **Force push**. Force push cần để dời tag khi vá khẩn (xem [releasing.md](releasing.md)).
3. Quyền trên pipeline: trên thư mục `\security` (ở mọi project có pipeline của team Security), đặt *Edit build pipeline*, *Delete build pipeline*, *Administer build permissions* thành **Deny** cho mọi nhóm ngoài team Security. Lý do: người sửa được pipeline có thể đổi nó sang chạy file YAML trong repo của họ.
4. Nếu dùng nhiều nhánh, áp policy cho mọi nhánh (`*`). Như vậy không ai trỏ được pipeline sang một nhánh chưa được duyệt.

## 7. Pipeline của app

1. Gửi file `apps/<app>/app-pipeline.yml` cho team app. Họ lưu nó thành `azure-pipelines.yml` ở thư mục gốc repo, rồi thay phần build và deploy mẫu ([for-app-teams.md](for-app-teams.md)).
2. Tạo pipeline từ file đó trong project của app. Team app có thể tự làm, hoặc dùng lệnh `az pipelines create` mà `onboard_azure.py` in ra.
3. Ở lần chạy đầu, bấm **Permit** cho repo `cicd-security`.
4. App `pipeline: managed` chưa có pipeline riêng, nên dùng `sec-<app>-ci` để scan mỗi lần push. Khi team đã có pipeline: đổi app sang `envelope` trong registry, chạy `generate`, đăng ký lại, rồi xoá `sec-<app>-ci`.

## 8. Required template check

Gắn check này lên environment và service connection dùng để deploy. Hướng dẫn chi tiết ở [required-template-check.md](required-template-check.md).

## 9. Compliance audit

Tạo pipeline `cicd-security-compliance`, cấp quyền như mục 4, rồi sửa `policies/compliance.yaml` (danh sách project cần kiểm tra, các repo được bỏ qua). Hướng dẫn chi tiết ở [compliance.md](compliance.md).

## 10. Khi repo app nằm ở project khác với cicd-security

Ví dụ: cicd-security ở project `Security`, còn app `dev-02` ở project `Shop`. Các pipeline được đặt như sau:

| Pipeline | Project | Lý do |
|---|---|---|
| Pipeline của app (`azure-pipelines.yml`) | **Shop** | Đây là pipeline của team app |
| `sec-dev-02-pr` | **Shop** | Build Validation chỉ chọn được pipeline cùng project với repo. File YAML vẫn được đọc từ `Security/cicd-security` |
| `sec-dev-02-full` (và `-ci`) | **Security** | Lịch chạy và trigger theo repo vẫn hoạt động giữa các project trong cùng organization |

```
Project Security                                   Project Shop
┌──────────────────────────────────┐               ┌──────────────────────────────────────────┐
│ repo cicd-security               │◄── envelope ──│ repo dev-02                              │
│   templates, modules (tag v2)    │    + config   │   azure-pipelines.yml (extends envelope) │
│   registry, policies (main)      │◄── YAML ──────│ pipeline \security\dev-02\sec-dev-02-pr  │
│ pipelines \security\dev-02\      │               │ main: Build Validation ──► -pr           │
│   sec-dev-02-full ── checkout ───┼──────────────►│       Required reviewer on the YAML file │
└──────────────────────────────────┘               └──────────────────────────────────────────┘
```

Các bước cấu hình:

1. Trong registry, đặt `project: Shop` cho app. Khối `security` trong file mẫu đã ghi sẵn `Security/cicd-security`.
2. `onboard_azure.py` tự đặt từng pipeline vào đúng project. Nếu làm bằng tay pipeline `-pr`: vào project `Shop` → New pipeline → Azure Repos Git → chọn project `Security` → `cicd-security` → `/apps/dev-02/security-pr.yml`.
3. Cấp quyền đọc theo cả hai chiều. `Security Build Service` đọc được `Shop/dev-02`. `Shop Build Service` đọc được `Security/cicd-security` và `Shop/dev-02`.
4. Đặt branch policy trên `Shop/dev-02`. Việc này cần quyền Project Administrator của `Shop`.
5. Khoá quyền *Edit build pipeline* trên thư mục `\security` của project `Shop`.

Project Administrator của `Shop` luôn xoá được branch policy. Cơ chế này bảo vệ trước developer, chứ không bảo vệ được trước admin của project đó. Nếu policy biến mất, compliance audit sẽ báo. Hãy giới hạn số admin và theo dõi Auditing log.

`resolve_app.py` và `prepare-target.sh` so sánh cả tên project lẫn tên repo. Vì vậy hai repo trùng tên ở hai project, ví dụ `Security/dev-01` và `Shop/dev-01`, không bị nhầm với nhau.

## 11. Kiểm tra toàn bộ

Sau khi cài xong, thử lần lượt các trường hợp sau để chắc mọi lớp hoạt động:

1. PR gate: dùng code trong `examples/dev-01-smoke/` (xem README trong đó). Tạo PR vào `main`. Kết quả đúng: *Security gate* fail và nút **Complete** bị khoá.
2. Envelope: đẩy code mẫu có lỗi lên một nhánh có trigger. Kết quả đúng: stage **Security - source** fail và stage build không chạy, kể cả khi đặt `condition: always()`.
3. Image: dùng `examples/dev-01-pipeline/azure-pipelines.yml` và `Dockerfile` của code mẫu. Kết quả đúng: **Security - image** fail vì base image cũ, và stage deploy không chạy.
4. Quy tắc của envelope: thêm job `deployment` vào `buildStages`. Kết quả đúng: pipeline không bắt đầu được (`errors/...yml: File not found`).
5. Kiểm tra tên app: đổi `appName` thành tên app khác. Kết quả đúng: bước `resolve` fail.
6. Required template check: cho một pipeline không dùng envelope deploy vào environment đã gắn check. Kết quả đúng: bị chặn.
7. Compliance audit: trên một nhánh thử, đổi `ref` sang `refs/heads/main`, rồi chạy audit với `--app`. Kết quả đúng: audit báo lỗi `pipeline-file`.
8. Kill switch: thêm một switch `audit` cho app mẫu, hạn 1 ngày, gộp vào `main` rồi chạy lại. Kết quả đúng: gate pass và hiện mục *Kill switches in effect*. Sau đó xoá switch.

## 12. Agent

- Mặc định các job bảo mật chạy trên máy của Microsoft (`ubuntu-latest`).
- Nếu dùng máy riêng (self-hosted), chạy `python scripts/generate_pipelines.py --set-pool <pool>`. Lệnh này chuyển mọi job bảo mật sang pool đó. Team app không đổi được pool của job bảo mật. Yêu cầu với máy agent và các khuyến nghị (dùng pool riêng, dùng agent một lần) có trong [self-hosted-agents.md](self-hosted-agents.md).
