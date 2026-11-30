# Troubleshooting

### PR hiện "1 required check not yet run", build không bao giờ chạy
- Pipeline YAML chưa nằm trên **default branch** của sec-01. Hãy merge vào `main` của sec-01.
- Pipeline chưa được permit dùng resource dev-01: mở run đang chờ và bấm **Permit**.
- PR đang ở trạng thái **Draft**: draft PR không trigger Build Validation.

### `the PR security pipeline must be queued by the Build Validation policy`
Bạn đã chạy tay `security-pr`. Pipeline này chỉ chạy được khi được queue từ branch policy của dev-01. Muốn scan thủ công thì chạy `security-ci` hoặc `security-full`.

### `could not fetch refs/pull/<id>/merge`
- PR đang có merge conflict nên Azure Repos không tạo được merge commit. Resolve conflict rồi push lại.
- Build service không có quyền Read trên dev-01 (xem setup, mục 4).

### `PR !N comes from repository 'X' but this pipeline scans 'Y'`
Build Validation của repo X đang trỏ nhầm vào pipeline của repo Y. Hãy tạo pipeline riêng cho X (setup, mục 9). Ngoài ra, PR từ fork không được hỗ trợ.

### `cannot tell which branch of the application repo triggered this run`
`security-ci` được trigger không phải từ resource `app`, ví dụ do ai đó thêm CI trigger cho sec-01. Giữ `trigger: none` và chỉ dùng `resources.repositories[].trigger`.

### `security-ci` không chạy khi push lên dev
- Repository resource trigger chỉ hoạt động với Azure Repos Git trong cùng organization.
- Kiểm tra pipeline đã được permit truy cập dev-01.
- Kiểm tra trong UI có bật *Override the YAML trigger* hay không.
- Nếu dev-01 ở project khác, tắt *Limit job authorization scope*.

### Push lên dev khi đang có PR mở → chạy 2 lần
Đây là hành vi đúng: `security-ci` chạy cho push, `security-pr` chạy cho PR. Nếu chỉ muốn scan ở PR, bỏ `dev` khỏi `trigger.branches` trong `security-ci.yml`.

### Gate `ERROR - scan incomplete, failing closed`
Một scanner bị lỗi. Xem log của step tương ứng. Các nguyên nhân hay gặp:
- **Semgrep:** không tải được rules từ `semgrep.dev` (mạng/proxy).
- **Trivy:** không tải được vulnerability DB (rate limit hoặc mạng). Chạy lại thường sẽ hết. Với self-hosted agent có thể dùng DB mirror qua `--db-repository`.
- **Docker** không có trên agent (self-hosted).

### `no Python dependency manifest found`
dev-01 chưa có `requirements.txt`, `poetry.lock`, `Pipfile.lock`, `uv.lock` hoặc `pyproject.toml`. Hãy thêm file này (nên dùng lock file có pin version để Trivy thấy cả transitive dependencies). Nếu repo thực sự không có dependency, đặt `trivyRequireManifest: false`.

### Gitleaks báo secret cũ trong lần chạy `full`
Đây là đúng mục đích của chế độ full. Rotate secret, sau đó xin exception theo `fingerprint` (dạng `file:rule:line`), hoặc rewrite history nếu cần.

### `python: command not found` / `UsePythonVersion` lỗi trên self-hosted
Cài Python 3.12 vào tool cache của agent, hoặc thay task này bằng một image Docker có Python.
