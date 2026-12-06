# Compliance audit

Envelope chỉ bảo vệ được những pipeline có dùng nó. Compliance audit trả lời câu hỏi còn lại: có pipeline nào không dùng envelope, dùng sai cách, hay đã bị sửa không?

Compliance audit là một pipeline chạy mỗi ngày một lần (`pipelines/compliance-audit.yml`, gọi script `scripts/compliance_audit.py`). Nó không chặn gì. Nó đọc trạng thái thật trên Azure DevOps qua REST API, rồi báo cho team Security những chỗ sai.

## Kiểm tra những gì

Mỗi dòng dưới đây là một loại kiểm tra. Cột "Mức" cho biết độ nghiêm trọng: `error` làm pipeline audit fail, `warning` là cảnh báo, `info` chỉ để biết.

| Kiểm tra | Áp dụng cho | Mức | Phát hiện điều gì |
|---|---|---|---|
| `repository` | Mọi app | error | Repo ghi trong registry không tồn tại, hoặc audit không đọc được |
| `pr-gate` | Mọi app | error | Thiếu pipeline `sec-<app>-pr`, thiếu Build Validation trên nhánh chính, hoặc policy bị tắt hay bị đổi thành không bắt buộc |
| `full-scan` | Mọi app | error / warning | Thiếu pipeline `sec-<app>-full`, hoặc lần chạy gần nhất fail |
| `ci-scan` | App `pipeline: managed` | error / warning | Thiếu pipeline `sec-<app>-ci`, hoặc lần chạy gần nhất fail |
| `pipeline-file` | App `pipeline: envelope` | error | File `/azure-pipelines.yml` có vấn đề: không tồn tại, không dùng `templates/envelope.yml@security`, trỏ `security` sang repo khác (ví dụ một repo giả do team tự tạo), dùng phiên bản envelope không được phép, ghi sai `appName`, hoặc tự viết `stages`/`jobs`/`steps` bên ngoài envelope |
| `pipeline` | App `pipeline: envelope` | error | Không có pipeline nào trong project chạy file đó |
| `expanded-yaml` | App `pipeline: envelope` | error | Kiểm tra YAML sau khi Azure đã dựng xong pipeline (preview API). Lỗi khi thiếu `security_source` hay `security_image`, phiên bản envelope không được phép, có stage không chờ `security_source`, hoặc có job deploy chạy trước `security_image` (ví dụ job được giấu trong một template khác) |
| `last-run` | App `pipeline: envelope` | error / warning | Lần chạy gần nhất trên nhánh chính không có stage bảo mật (tức đã chạy bằng file YAML khác), stage bảo mật fail, hoặc đã quá `max_days_since_last_run` ngày không chạy |
| `reviewer-policy` | App `pipeline: envelope` | error | Không có người duyệt bắt buộc trên `/azure-pipelines.yml` |
| `pipeline-changes` | App `pipeline: envelope` | info | Ai đã sửa file pipeline trong 30 ngày qua |
| `unregistered` | Các project liệt kê trong `compliance.yaml` | error | Có repo mới chưa được đăng ký |
| `switches` | Không áp dụng riêng | info / warning | Các kill switch đang có hiệu lực, và các switch đã hết hạn nhưng chưa xoá |

Kết quả gồm hai file:

- `compliance-report.md`: hiện trong summary của lần chạy, để người đọc.
- `compliance-report.json`: để máy đọc. File này có thêm thông tin thống kê: kết quả và thời gian chạy của các stage bảo mật trong lần chạy gần nhất của từng app.

Nếu có ít nhất một lỗi mức `error`, pipeline audit fail. Nhờ vậy team Security nhận thông báo như với mọi pipeline fail khác.

## Cấu hình: `policies/compliance.yaml`

```yaml
projects: [dev-01, dev-02]                 # mọi repo trong các project này phải được đăng ký
ignore_repos: [dev-01/cicd-security]       # các repo cố ý không scan
allowed_envelope_refs: [refs/tags/v2]      # các phiên bản envelope mà app được phép dùng
allowed_envelope_versions: ["2.0.0"]       # giá trị CICD_ENVELOPE_VERSION được chấp nhận
pipeline_path: /azure-pipelines.yml
max_days_since_last_run: 14
```

Khi phát hành envelope mới, thêm tag và phiên bản mới vào hai danh sách `allowed_envelope_refs` và `allowed_envelope_versions`. Khi hết thời gian chuyển đổi, xoá bản cũ ra (xem [releasing.md](releasing.md)).

## Cài đặt

1. Tạo pipeline `cicd-security-compliance` từ file `/pipelines/compliance-audit.yml`, trong project chứa cicd-security.
2. Tạo một PAT chỉ có quyền đọc cho audit. Token mặc định của pipeline (`System.AccessToken`) không đủ, vì hai lý do:
   - Khi tuỳ chọn *Protect access to repositories in YAML pipelines* bật (mặc định với project mới), token chỉ thấy các repo mà chính file YAML nhắc tới. Audit khi đó báo `repository ... not found` cho mọi app, kể cả app cùng project, và không phát hiện được repo chưa đăng ký.
   - Khi *Limit job authorization scope to current project* bật, token không vào được project khác.

   Cách làm:
   - Tạo PAT với các quyền **Code: Read**, **Build: Read & execute** (preview API dùng lệnh POST nên cần quyền execute) và **Project and Team: Read**. Tốt nhất là tạo PAT từ một tài khoản riêng chỉ dùng cho việc này. Đặt ngày hết hạn và nhắc lịch gia hạn.
   - Mở pipeline `cicd-security-compliance` → **Edit → Variables → New variable**. Đặt tên `COMPLIANCE_PAT`, dán PAT vào, đánh dấu **Keep this value secret**. Cũng có thể dùng variable group.
   - File YAML đã chuyển biến này vào `AZURE_DEVOPS_EXT_PAT`. Script ưu tiên dùng PAT. Nếu không có PAT, nó dùng token mặc định và ghi rõ trong log rằng kết quả bị giới hạn.
3. Tài khoản tạo PAT cần quyền **Read** trên mọi project được kiểm tra. Thêm tài khoản vào nhóm Readers của từng project là đủ.

Có thể chạy thử trên máy của bạn (PAT cần quyền *Code: Read*, *Build: Read*, *Project and Team: Read*):

```bash
AZURE_DEVOPS_EXT_PAT=... python scripts/compliance_audit.py --org https://dev.azure.com/<org> --app dev-01   # một app
AZURE_DEVOPS_EXT_PAT=... python scripts/compliance_audit.py --org https://dev.azure.com/<org>                # mọi app
```

Trên Windows PowerShell: `$env:AZURE_DEVOPS_EXT_PAT = "..."; py scripts\compliance_audit.py --org ...`.

> Script dùng REST API có tài liệu chính thức (api-version 7.1) nhưng **chưa chạy với organization thật**. Logic được kiểm tra bằng test với API giả lập (`tests/test_compliance_audit.py`). Lần đầu, hãy chạy với `--app` cho một app và đối chiếu kết quả với giao diện.

## Xử lý khi audit báo lỗi

| Lỗi | Thường do | Cách xử lý |
|---|---|---|
| `unregistered` | Một team vừa tạo repo mới | Đăng ký repo đó ([scaling.md](scaling.md)), hoặc thêm vào `ignore_repos` và ghi lý do trong PR |
| `pipeline-file` hoặc `expanded-yaml` | Team đã sửa file pipeline (lẽ ra phải bị chặn bởi người duyệt bắt buộc), hoặc dùng phiên bản envelope cũ | Liên hệ team. Xem `pipeline-changes` để biết commit nào đã sửa. Kiểm tra vì sao policy người duyệt không chặn |
| `last-run` "did not run security_source" | Có người chạy pipeline bằng file YAML khác, ví dụ đổi đường dẫn YAML trong giao diện | Kiểm tra quyền *Edit pipeline* và Auditing log của project |
| `reviewer-policy` | Lúc đăng ký app bị thiếu bước, hoặc policy đã bị xoá | Chạy lại `onboard_azure.py --apply` |
| `pr-gate` báo policy bị tắt hoặc không bắt buộc | Admin project của app đã đổi policy | Bật lại policy, rồi kiểm tra Auditing log |
