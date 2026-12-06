# Compliance audit

Envelope bảo vệ pipeline **đang dùng** nó. Compliance audit trả lời câu hỏi còn lại: *có pipeline nào không dùng, dùng sai, hay đã bị sửa không?* Nó chạy hằng ngày (`pipelines/compliance-audit.yml`, script `scripts/compliance_audit.py`) và đọc trạng thái thật trên Azure DevOps qua REST API.

## Kiểm tra gì

| Check | Áp dụng cho | Mức | Phát hiện |
|---|---|---|---|
| `repository` | mọi app | error | Repo trong registry không tồn tại hoặc audit không đọc được |
| `pr-gate` | mọi app | error | Thiếu `sec-<app>-pr`, thiếu Build Validation trên default branch, hoặc policy bị tắt / chuyển thành Optional |
| `full-scan` | mọi app | error / warning | Thiếu `sec-<app>-full`; lần chạy gần nhất fail |
| `ci-scan` | `pipeline: managed` | error / warning | Thiếu `sec-<app>-ci`; lần chạy gần nhất fail |
| `pipeline-file` | `pipeline: envelope` | error | `/azure-pipelines.yml` không có, không extends `templates/envelope.yml@security`, alias `security` trỏ sang repo khác (ví dụ repo giả mạo do team tự tạo), `ref` không thuộc danh sách release được phép, `appName` sai, hoặc định nghĩa `stages`/`jobs`/`steps` bên ngoài envelope |
| `pipeline` | `pipeline: envelope` | error | Không có pipeline nào trong project chạy file đó |
| `expanded-yaml` | `pipeline: envelope` | error | YAML **sau khi expand** (preview API) thiếu `security_source` / `security_image`, version envelope không được phép, có stage không phụ thuộc `security_source`, hoặc job `deployment` chạy trước `security_image` (ví dụ giấu trong job template) |
| `last-run` | `pipeline: envelope` | error / warning | Lần chạy gần nhất trên default branch không có stage bảo mật (chạy bằng YAML khác), stage bảo mật fail, hoặc quá `max_days_since_last_run` ngày chưa chạy |
| `reviewer-policy` | `pipeline: envelope` | error | Không có required reviewer (blocking) trên `/azure-pipelines.yml` |
| `pipeline-changes` | `pipeline: envelope` | info | Ai đã sửa file pipeline trong 30 ngày qua |
| `unregistered` | các project trong `compliance.yaml` | error | Repo mới chưa được onboard |
| `switches` | — | info / warning | Kill switch đang hiệu lực; switch đã hết hạn nhưng chưa xoá |

Kết quả: `compliance-report.md` (summary của run), `compliance-report.json` (máy đọc được, kèm telemetry: kết quả và thời gian của các stage bảo mật trong lần chạy gần nhất của từng app). Run **fail** khi có ít nhất một `error`, nên Security team nhận notification như mọi pipeline fail khác.

## Cấu hình: `policies/compliance.yaml`

```yaml
projects: [dev-01, dev-02]                 # mọi repo trong các project này phải được đăng ký
ignore_repos: [dev-01/cicd-security]       # repo cố ý không scan
allowed_envelope_refs: [refs/tags/v2]      # release app được phép pin
allowed_envelope_versions: ["2.0.0"]       # CICD_ENVELOPE_VERSION chấp nhận trong YAML đã expand
pipeline_path: /azure-pipelines.yml
max_days_since_last_run: 14
```

Khi phát hành envelope mới, thêm ref/version mới vào hai danh sách; khi hết thời gian chuyển đổi thì bỏ bản cũ ra (xem [releasing.md](releasing.md)).

## Cài đặt

1. Tạo pipeline `cicd-security-compliance` từ `/pipelines/compliance-audit.yml` trong project của cicd-security.
2. **Cấp một PAT chỉ đọc cho audit.** Token mặc định của job (`System.AccessToken`) **không đủ**:
   - Khi *Protect access to repositories in YAML pipelines* bật (mặc định với project mới), token chỉ thấy các repo mà chính YAML tham chiếu. Audit khi đó báo `repository ... not found` cho mọi app, kể cả app cùng project, và không phát hiện được repo chưa đăng ký.
   - Khi *Limit job authorization scope to current project* bật, token không vào được project khác.

   Làm như sau:
   - Tạo PAT (tốt nhất của một **service account** chỉ dùng cho việc này) với scope **Code: Read**, **Build: Read & execute** (preview API là POST), **Project and Team: Read**. Đặt hạn và nhắc gia hạn.
   - Pipeline `cicd-security-compliance` → **Edit → Variables → New variable**: tên `COMPLIANCE_PAT`, dán PAT, đánh dấu **Keep this value secret**. Có thể dùng variable group thay thế.
   - YAML map nó vào `AZURE_DEVOPS_EXT_PAT`. Script ưu tiên PAT, chỉ dùng job token khi không có PAT, và khi đó ghi rõ trong log rằng kết quả bị giới hạn.
3. Service account cần quyền **Read** trên các project được audit (thêm vào nhóm Readers của từng project là đủ).

Chạy thử trên máy (PAT cần scope *Code: Read*, *Build: Read*, *Project and Team: Read*):

```bash
AZURE_DEVOPS_EXT_PAT=... python scripts/compliance_audit.py --org https://dev.azure.com/<org> --app dev-01
AZURE_DEVOPS_EXT_PAT=... python scripts/compliance_audit.py --org https://dev.azure.com/<org>      # toàn bộ
```

Trên Windows PowerShell: `$env:AZURE_DEVOPS_EXT_PAT = "..."; py scripts\compliance_audit.py --org ...`.

> Script dùng các REST API có tài liệu (api-version 7.1) nhưng **chưa chạy với organization thật**. Logic được kiểm tra bằng test với API giả lập (`tests/test_compliance_audit.py`). Lần đầu hãy chạy với `--app` cho một app và đối chiếu kết quả với UI.

## Xử lý khi audit báo lỗi

| Lỗi | Thường là | Cách xử lý |
|---|---|---|
| `unregistered` | Team mới tạo repo | Onboard ([scaling.md](scaling.md)) hoặc thêm vào `ignore_repos` kèm lý do trong PR |
| `pipeline-file` / `expanded-yaml` | Team sửa pipeline (lẽ ra required reviewer phải chặn) hoặc pin ref cũ | Liên hệ team, xem `pipeline-changes` để biết commit nào; kiểm tra vì sao reviewer policy không chặn |
| `last-run` "did not run security_source" | Có người chạy pipeline bằng YAML khác (ví dụ đổi đường dẫn YAML trong UI) | Kiểm tra *Edit pipeline* permission và Auditing log của project |
| `reviewer-policy` | Onboard thiếu bước, hoặc policy bị xoá | Chạy lại `onboard_azure.py --apply` |
| `pr-gate` Optional/disabled | Project admin của app đổi policy | Bật lại, kiểm tra Auditing log |
