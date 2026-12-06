# Quick start: dựng môi trường test bằng một lệnh

Trang này giúp bạn thấy toàn bộ mô hình hoạt động trên một organization Azure DevOps dùng để test, chỉ bằng một lệnh.

Script `scripts/quickstart_azure.py` làm hết các việc sau: tạo repo, đẩy code lên, tạo tag, tạo pipeline, cấp quyền, đặt branch policy, tạo pull request thử, và chạy pipeline lần đầu.

Script chạy được trên macOS, Windows và Ubuntu. Bạn chỉ cần Python 3.9 trở lên và thư viện PyYAML. Không cần cài `git` hay `az`, vì script làm mọi việc qua REST API của Azure DevOps, dùng một PAT để đăng nhập.

> Chỉ dùng với organization test. Script sẽ thay toàn bộ nội dung repo security bằng nội dung của repo này, rồi cấu hình lại cho các app trong file config.

## 1. Chuẩn bị

1. Cài Python và PyYAML: `pip install -r scripts/requirements.txt`. Trên Windows: `py -m pip install --user -r scripts/requirements.txt`.
2. Tạo một PAT (User settings → Personal access tokens) cho organization test. Đặt hạn ngắn. Cách đơn giản nhất là chọn **Full access**. Nếu muốn cấp ít quyền nhất, cần các quyền sau: Code (Read, write & manage), Build (Read & execute), Project and Team (Read, write & manage), Identity (Read), Security (Manage), Environment (Read & manage).
3. Kiểm tra agent. Organization mới tạo chưa được Microsoft cấp parallel job miễn phí, tức là chưa có máy để chạy pipeline. Nếu pipeline báo *No hosted parallelism has been purchased or granted*, bạn có hai lựa chọn. Một là gửi form xin cấp miễn phí tại https://aka.ms/azpipelines-parallelism-request, thường mất 2 tới 3 ngày làm việc. Hai là dùng self-hosted agent, tức máy của bạn.
4. Mở `quickstart/azure-demo.yaml` và kiểm tra thông tin. File đã điền sẵn 3 repo của bạn:

```yaml
security_repo: https://trunglk150901@dev.azure.com/trunglk150901/security-centralization/_git/security-centralization
envelope_tag: v2
apps:
  - name: app-01
    repo: https://trunglk150901@dev.azure.com/trunglk150901/commercial-web-app/_git/app-01
    image: true            # app này build image, nên có thêm stage scan image và stage deploy demo
  - name: app-02
    repo: https://trunglk150901@dev.azure.com/trunglk150901/security-centralization/_git/app-02
    image: false
```

Nếu dùng self-hosted agent, khai báo trong khối `agent:` của file config (pool `ubuntu`, agent `ubuntu-01`). Xoá khối này nếu muốn dùng máy của Microsoft. Máy agent cần có Docker, git, `python3`, `python3-venv` và `shellcheck`, xem [self-hosted-agents.md](self-hosted-agents.md). Khi dùng self-hosted agent, bạn không cần xin cấp miễn phí như ở bước 3.

## 2. Chạy

Nên chạy hai lần. Lần đầu không có `--apply`: script chỉ đọc và in ra những gì nó sẽ làm. Khi thấy ổn, chạy lại với `--apply` để thực hiện thật.

```bash
# macOS / Ubuntu
export AZURE_DEVOPS_EXT_PAT=<PAT>                      # hoặc bỏ dòng này, script sẽ hỏi PAT (không hiện ra màn hình)
python3 scripts/quickstart_azure.py                    # xem trước
python3 scripts/quickstart_azure.py --apply            # thực hiện
```

```powershell
# Windows PowerShell
$env:AZURE_DEVOPS_EXT_PAT = "<PAT>"
py scripts\quickstart_azure.py
py scripts\quickstart_azure.py --apply
```

Chạy lại nhiều lần cũng an toàn. Nếu script lỗi giữa chừng, bạn sửa nguyên nhân rồi chạy lại. Những gì đã có được giữ nguyên (đánh dấu `=` trong output), script chỉ tạo phần còn thiếu (đánh dấu `+`). Nếu bạn sửa code trong repo này rồi chạy lại, script chỉ đẩy phần thay đổi lên, và dời tag `v2` sang commit mới.

## 3. Script làm những gì

| Bước | Kết quả |
|---|---|
| 1. Project và repo | Tạo project `commercial-web-app` và các repo `app-01`, `app-02` nếu chưa có |
| 2. Repo security | Đẩy repo này lên nhánh `main`, tạo tag `v2`. Registry và cấu hình compliance được viết lại cho `app-01` và `app-02`, các file sinh tự động được sinh lại |
| 3. Repo app | Đẩy một app mẫu không có lỗi (`examples/quickstart-app`) kèm file `azure-pipelines.yml` dùng envelope. Riêng `app-01` có thêm Dockerfile, bước build image, `save-image` và một stage deploy demo |
| 4. Pipeline | Trong project `commercial-web-app`: `sec-app-01-pr` và pipeline `app-01`. Trong project `security-centralization`: `sec-app-02-pr`, các `sec-*-full`, `cicd-security-selftest`, `cicd-security-compliance` và pipeline `app-02` |
| 5. Quyền | Cho build service của mỗi project quyền đọc repo ở project bên kia. Cho phép trước các pipeline dùng repo, nên bạn không phải bấm *Permit* |
| 6. Branch policy | Trên nhánh `main` của mỗi app: bắt buộc PR phải qua `sec-<app>-pr`, và mọi thay đổi `/azure-pipelines.yml` phải có bạn duyệt |
| 7. PR thử | Tạo nhánh `test/security-gate` chứa code cố ý có lỗi (code trong `examples/dev-01-smoke` và một token GitHub giả), rồi mở một PR cho mỗi app |
| 8. Chạy | Chạy `app-01`, `app-02`, các `sec-*-full` và `selftest` |

Cuối output có link tới các pipeline và PR. Script ghi lại project và repo nào do nó tạo mới vào file `quickstart/.quickstart-state.json`. Lệnh dọn dẹp dùng file này để biết được phép xoá gì.

## 4. Kết quả bạn sẽ thấy

| Ở đâu | Kết quả đúng |
|---|---|
| PR thử của `app-01` và `app-02` | Kiểm tra *Security gate* fail vì có secret, có lỗi Semgrep mức ERROR, và có thư viện PyYAML 5.3 với lỗ hổng CRITICAL. Nút Complete bị khoá. Đừng gộp các PR này |
| Lần chạy `app-01` trên `main` | `Security - source` pass, rồi `Build and test`, rồi `Security - image` (Trivy image và SBOM), rồi `Deploy (demo)` |
| Lần chạy `app-02` | `Security - source` pass, rồi build, rồi `Security - image` báo "no image to scan" vì app này không có image |
| Các `sec-*-full` | Pass, vì code mẫu không có lỗi trong toàn bộ lịch sử |
| `cicd-security-selftest` | Pass |

Một số thứ nên thử thêm:

- Sửa `azure-pipelines.yml` của một app qua PR. Bạn sẽ thấy PR yêu cầu người duyệt.
- Đặt `condition: always()` cho stage build, rồi đưa code có lỗi lên `main` qua PR. Stage build vẫn không chạy.
- Chạy `cicd-security-compliance`. Trước đó, tạo cho pipeline này một biến bí mật tên `COMPLIANCE_PAT`, chứa một PAT chỉ có quyền đọc. Nếu thiếu biến này, bước kiểm tra sẽ báo `repository ... not found` cho mọi app (xem [compliance.md](compliance.md#cài-đặt)).
- Gắn Required template check lên environment `app-01-dev`. Environment này được tạo ở lần deploy đầu tiên. Xem [required-template-check.md](required-template-check.md).

## 5. Dọn dẹp

Cũng như lúc tạo, nên chạy xem trước rồi mới xoá thật:

```bash
python3 scripts/quickstart_azure.py --destroy            # xem trước: liệt kê những gì sẽ xoá
python3 scripts/quickstart_azure.py --destroy --apply    # xoá thật (script yêu cầu gõ lại tên organization để xác nhận)
```

Những thứ sau luôn bị xoá:

| Thứ bị xoá | Cách script nhận ra |
|---|---|
| PR thử và PR cập nhật | Nhánh nguồn là `test/security-gate` hoặc `quickstart/update`. PR bị đóng (abandon) |
| Branch policy | Policy *Security gate* trỏ tới `sec-<app>-pr`, và required reviewer trên `/azure-pipelines.yml` có ghi chú của script |
| Pipeline, kèm các lần chạy | Đúng tên do script tạo. Nếu có pipeline cùng tên nhưng trỏ tới repo, file YAML hoặc thư mục khác, script giữ lại và báo cho bạn |
| Nhánh `test/security-gate`, `quickstart/update` và tag `v2` | |
| Environment `<app>-dev` | Chỉ xoá environment do pipeline demo tạo |
| Quyền đọc giữa hai project | Chỉ xoá khi quyền hiện tại đúng bằng quyền script đã cấp. Nếu ai đó đã cấp thêm, script giữ lại và báo |

Project và repo chỉ bị xoá nếu chính script đã tạo ra chúng (ghi trong `quickstart/.quickstart-state.json`). Project hay repo có sẵn từ trước được giữ lại, kèm các file đã đẩy lên. Nếu muốn xoá cả chúng:

```bash
python3 scripts/quickstart_azure.py --destroy --apply --delete-repos       # xoá cả repo có sẵn
python3 scripts/quickstart_azure.py --destroy --apply --delete-projects    # xoá cả project có sẵn
```

Repo bị xoá được đưa vào thùng rác và khôi phục được trong 30 ngày. Project khôi phục được trong 28 ngày (Organization settings → Overview → Recently deleted projects). Chạy `--destroy` nhiều lần cũng không sao, lần sau script sẽ báo *Nothing to delete*.

## 6. Nếu có lỗi

| Thông báo | Nguyên nhân và cách xử lý |
|---|---|
| `HTTP 401` hoặc `not authenticated` | PAT tạo cho organization khác, đã hết hạn, hoặc thiếu quyền |
| `HTTP 403` khi tạo project | Bạn cần quyền Project Collection Administrator. Hoặc tự tạo project trước rồi chạy lại |
| `! granting ... failed`, hoặc pipeline báo `TF401019: The Git repository ... does not exist or you do not have permissions` | Pipeline ở project này chưa được đọc repo ở project kia. Cấp quyền bằng tay: vào project chứa repo → Project settings → Permissions → **Readers** → Members, thêm `<project chứa pipeline> Build Service (<org>)`. Nếu tuỳ chọn *Limit job authorization scope to current project* đang tắt (Project settings → Pipelines → Settings), thì thêm `Project Collection Build Service (<org>)` thay vào đó |
| `! authorizing ... failed` | Ở lần chạy đầu của pipeline, bấm **View → Permit** |
| Lần chạy bị kẹt với *No hosted parallelism* | Xem bước 3 ở mục 1 |
| `Security - image` fail trên `main` của app-01 | Base image `python:3.12-slim` vừa có lỗ hổng CRITICAL đã có bản vá. Đây là gate đang làm đúng việc. Build lại sau khi image gốc được cập nhật, hoặc thêm exception có thời hạn |

> Script dùng REST API có tài liệu chính thức (api-version 7.1). Script được kiểm tra bằng một bản giả lập Azure DevOps (`tests/test_quickstart.py`) và đã chạy trọn vẹn trên một organization thật với self-hosted agent. Nếu một bước báo lỗi, gửi lại toàn bộ output để được hỗ trợ.
