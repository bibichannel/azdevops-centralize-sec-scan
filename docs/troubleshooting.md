# Troubleshooting

### PR hiện "1 required check not yet run", build không bao giờ chạy
- Pipeline YAML chưa nằm trên **default branch** của cisd-security. Hãy merge vào `main`.
- Pipeline chưa được permit dùng resource dev-01: mở run đang chờ và bấm **Permit**.
- PR đang ở trạng thái **Draft**: draft PR không trigger Build Validation.

### `the PR security pipeline must be queued by the Build Validation policy`
Bạn đã chạy tay `sec-<app>-pr`. Pipeline này chỉ chạy được khi được queue từ branch policy của dev-01. Muốn scan thủ công thì chạy `sec-<app>-ci` hoặc `sec-<app>-full`.

### `could not fetch refs/pull/<id>/merge`
- PR đang có merge conflict nên Azure Repos không tạo được merge commit. Resolve conflict rồi push lại.
- Build service không có quyền Read trên dev-01 (xem setup, mục 4).

### `PR !N comes from repository 'X' but this pipeline scans 'Y'`
Build Validation của repo X đang trỏ nhầm vào pipeline của repo Y. Hãy onboard X như một app riêng (`docs/scaling.md`). Ngoài ra, PR từ fork không được hỗ trợ.

### `cannot tell which branch of the application repo triggered this run`
- Template đọc nhánh của app qua `$[ resources.repositories.app.ref ]` (runtime expression, trong `modules/vars.yml`). Dạng macro `$(resources.repositories.app.ref)` **không** được Azure thay giá trị. Nếu bạn tự viết template, hãy dùng `$[ ... ]`.
- Nếu biến vẫn rỗng, script tự lấy nhánh có tip trùng với commit vừa checkout. Lỗi chỉ còn xuất hiện khi commit đó không phải tip của nhánh nào. Trường hợp này xảy ra khi chạy tay và chọn một commit cụ thể ở mục *Resources*: hãy chọn một branch thay vì một commit.
- Không thêm CI trigger cho chính cisd-security. Giữ `trigger: none` và chỉ dùng `resources.repositories[].trigger`.

### `sec-<app>-ci` không chạy khi push
- Repository resource trigger chỉ hoạt động với Azure Repos Git trong cùng organization.
- Kiểm tra pipeline đã được permit truy cập dev-01.
- Kiểm tra trong UI có bật *Override the YAML trigger* hay không.
- Nếu dev-01 ở project khác, cấp quyền đọc chéo (setup, mục 10). Không tắt *Limit job authorization scope*.

### Push lên dev khi đang có PR mở → chạy 2 lần
Đây là hành vi đúng: `sec-<app>-ci` chạy cho push, `sec-<app>-pr` chạy cho PR. Nếu chỉ muốn scan ở PR, bỏ nhánh đó khỏi `ci_branches` của app trong `apps/registry.yaml` rồi chạy `python tasks.py generate`.

### Gate `ERROR - scan incomplete, failing closed`
Một scanner bị lỗi. Xem log của step tương ứng. Các nguyên nhân hay gặp:
- **Semgrep:** không tải được rules từ `semgrep.dev` (mạng/proxy).
- **Trivy:** không tải được vulnerability DB (rate limit hoặc mạng). Chạy lại thường sẽ hết. Với self-hosted agent có thể dùng DB mirror qua `--db-repository`.
- **Docker** không có trên agent (self-hosted).

### `no Python dependency manifest found`
dev-01 chưa có `requirements.txt`, `poetry.lock`, `Pipfile.lock`, `uv.lock` hoặc `pyproject.toml`. Hãy thêm file này (nên dùng lock file có pin version để Trivy thấy cả transitive dependencies). Nếu repo thực sự không có dependency, đặt `TRIVY_REQUIRE_MANIFEST: false` trong `settings` của app.

### Gitleaks báo secret cũ trong lần chạy `full`
Đây là đúng mục đích của chế độ full. Rotate secret, sau đó xin exception theo `fingerprint` (dạng `file:rule:line`), hoặc rewrite history nếu cần.

### `python: command not found` / `UsePythonVersion` lỗi trên self-hosted
Cài Python 3.12 vào tool cache của agent, hoặc thay task này bằng một image Docker có Python.

### `tool 'x' has no policy` / `unknown tool`
Tool được bật cho app nhưng chưa có `tools.<x>` trong `policies/security-gates.yaml`, hoặc chưa có folder `tools/<x>/`. Chạy `python tasks.py check` để xem lỗi đầy đủ.

### `generated pipelines are out of date` trong selftest
Ai đó đã sửa `apps/registry.yaml` mà chưa chạy `python tasks.py generate`, hoặc đã sửa tay file trong `apps/<app>/`. Chạy `python tasks.py generate` rồi commit lại.

### Không chọn được pipeline `sec-<app>-pr` trong Build Validation
Pipeline nằm ở project khác với repo app, mà Build Validation chỉ liệt kê pipeline của cùng project. Hãy tạo riêng `sec-<app>-pr` trong project của app, trỏ YAML về cisd-security; `-full` (và `-ci`) vẫn để ở project của cisd-security (xem `setup-azure-devops.md` mục 10).

### `TF401019` / `repository ... does not exist or you do not have permissions` khi checkout cisd-security
Identity build service của project chứa pipeline chưa có quyền đọc project hoặc repo bên kia. Cần **cả hai**: *View project-level information* trên project kia (ví dụ thêm vào nhóm Readers) và Read trên repo; chỉ có quyền repo vẫn ra TF401019. Pipeline của app và `sec-<app>-pr` (ở project app) cần đọc `cisd-security`; `-ci`/`-full` (ở project security) cần đọc repo app. Xem `setup-azure-devops.md` mục 4 và 10.

## Envelope (pipeline của app)

### `/errors/<tên-file>.yml: File not found` ngay khi queue run
Envelope từ chối stage của bạn, tên file chính là lý do:
- `stage-names-security_source-and-security_image-are-reserved.yml`: đổi tên stage.
- `deployment-jobs-must-be-in-deployStages-not-buildStages.yml`: chuyển job `deployment:` sang `deployStages`.
Xem [for-app-teams.md](for-app-teams.md#3-quy-tắc-cho-stage-của-bạn).

### `The 'buildStages' parameter is not a valid StageList` ... `File /templates/modules/... not found`
Template của cisd-security được tham chiếu bên trong `buildStages` / `deployStages` bằng đường dẫn tương đối. Stage được expand bên trong `templates/envelope.yml`, nên Azure tính đường dẫn từ `templates/`. Dùng đường dẫn tuyệt đối: `- template: /modules/steps/save-image.yml@security`.

### `Expected a sequence` / lỗi compile ở `dependsOn`
`dependsOn` trong `buildStages` / `deployStages` phải là danh sách: `dependsOn: [build]`, không phải `dependsOn: build`.

### `application 'x' is not registered in cisd-security apps/registry.yaml`
`appName` sai chính tả hoặc app chưa được onboard. Liên hệ Security team.

### `this pipeline scans repository 'a/b' but appName 'x' is registered for 'c/d'`
`appName` phải là tên của **chính repo này** trong registry. Nếu repo vừa đổi tên hoặc chuyển project, Security team cập nhật `repository` / `project` trong registry.

### `requires an image scan for <app>, but this pipeline publishes no image`
Registry đặt `image.required: true` cho app. Thêm `/modules/steps/save-image.yml@security` (có dấu `/` ở đầu) vào job build image và đặt `imageArtifact` ([for-app-teams.md](for-app-teams.md#2-nếu-bạn-build-container-image)).

### `image.tar does not match the sha256 in image-metadata.json`
Artifact image bị sửa hoặc bị publish lại sau `save-image`. Chỉ publish artifact bằng module `save-image`.

### `could not fetch refs/heads/main of the security repository - using the configuration of the pinned release`
Build service của project app không fetch được `main` của cisd-security (thường do quyền). Job vẫn chạy với cấu hình đi kèm tag, nên exception/switch mới chưa có hiệu lực. Cấp quyền **Read** trên cisd-security cho `<project app> Build Service (<org>)`.

### `... has schema version N, this envelope release supports M`
Cấu hình trên `main` đã chuyển sang schema mới mà release app đang pin chưa hiểu. Job dùng cấu hình của release (warning). Nâng `ref` của app lên release mới ([releasing.md](releasing.md)).

### `unknown tool 'x'` khi app dùng tag cũ
Registry trên `main` bật một tool mà release của app chưa có. Nâng `ref` của app, hoặc chỉ bật tool đó cho app đã dùng release mới.

### `CISD_SETTINGS_FILE is not set`
Một script scan chạy mà không có bước resolve trước đó. Chỉ xảy ra khi tự ghép module theo cách khác envelope. Luôn dùng `modules/source-scan-job.yml` / `image-scan-job.yml`.
