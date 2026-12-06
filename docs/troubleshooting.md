# Xử lý lỗi thường gặp

Mỗi mục dưới đây bắt đầu bằng thông báo lỗi hoặc triệu chứng bạn thấy, rồi giải thích nguyên nhân và cách sửa. Phần đầu dành cho các pipeline của team Security. Phần sau dành cho pipeline của app dùng envelope.

## Pipeline của team Security

### PR hiện "1 required check not yet run", pipeline không bao giờ chạy

Có ba nguyên nhân hay gặp:

- File YAML của pipeline chưa có trên nhánh mặc định của cicd-security. Hãy gộp nó vào `main`.
- Pipeline chưa được phép dùng repo của app. Mở lần chạy đang chờ và bấm **Permit**.
- PR đang ở trạng thái **Draft**. PR nháp không kích hoạt Build Validation.

### `the PR security pipeline must be queued by the Build Validation policy`

Bạn đã chạy tay pipeline `sec-<app>-pr`. Pipeline này chỉ chạy được khi do branch policy của repo app kích hoạt. Muốn scan bằng tay, hãy chạy `sec-<app>-ci` hoặc `sec-<app>-full`.

### `could not fetch refs/pull/<id>/merge`

`refs/pull/<id>/merge` là commit tạm mà Azure Repos tạo ra khi gộp thử PR. Lỗi này xảy ra khi:

- PR đang có xung đột (merge conflict), nên Azure không tạo được commit gộp thử. Giải quyết xung đột rồi đẩy code lại.
- Build service không có quyền đọc repo app (xem [setup-azure-devops.md](setup-azure-devops.md), mục 4).

### `PR !N comes from repository 'X' but this pipeline scans 'Y'`

Build Validation của repo X đang trỏ nhầm vào pipeline của repo Y. Hãy đăng ký X như một app riêng ([scaling.md](scaling.md)). Ngoài ra, PR từ một bản fork của repo không được hỗ trợ.

### `cannot tell which branch of the application repo triggered this run`

- Template đọc tên nhánh của app qua biểu thức `$[ resources.repositories.app.ref ]` trong `modules/vars.yml`. Biểu thức này được tính lúc chạy. Dạng `$(resources.repositories.app.ref)` thì Azure không thay giá trị. Nếu bạn tự viết template, hãy dùng dạng `$[ ... ]`.
- Nếu biến vẫn rỗng, script tự tìm nhánh có commit mới nhất trùng với commit vừa lấy về. Lỗi chỉ còn xảy ra khi commit đó không phải commit mới nhất của nhánh nào. Trường hợp này thường gặp khi bạn chạy tay và chọn một commit cụ thể ở mục *Resources*. Hãy chọn một nhánh thay vì một commit.
- Không thêm trigger CI cho chính repo cicd-security. Giữ `trigger: none` và chỉ dùng `resources.repositories[].trigger`.

### `sec-<app>-ci` không chạy khi có push

- Trigger theo repo chỉ hoạt động với repo Azure Repos Git trong cùng organization.
- Kiểm tra pipeline đã được phép dùng repo app chưa.
- Kiểm tra trên giao diện có bật *Override the YAML trigger* không. Nếu có, trigger trong file YAML bị bỏ qua.
- Nếu repo app ở project khác, cấp quyền đọc chéo giữa hai project ([setup-azure-devops.md](setup-azure-devops.md), mục 10). Không tắt *Limit job authorization scope*.

### Đẩy code lên `dev` khi đang có PR mở thì pipeline chạy 2 lần

Đây là hành vi đúng. `sec-<app>-ci` chạy cho lần push, còn `sec-<app>-pr` chạy cho PR. Nếu chỉ muốn scan ở PR, bỏ nhánh đó khỏi `ci_branches` của app trong `apps/registry.yaml`, rồi chạy `python tasks.py generate`.

### Gate báo `ERROR - scan incomplete, failing closed`

Một công cụ scan bị lỗi giữa chừng, nên gate fail để an toàn. Xem log của step tương ứng. Nguyên nhân hay gặp:

- Semgrep: không tải được bộ luật từ `semgrep.dev`, thường do mạng hoặc proxy.
- Trivy: không tải được dữ liệu lỗ hổng, do bị giới hạn số lần tải hoặc do mạng. Chạy lại thường sẽ hết. Với máy agent riêng, có thể dùng một bản sao dữ liệu qua tuỳ chọn `--db-repository`.
- Máy agent riêng chưa cài Docker.

### `no Python dependency manifest found`

Repo app không có file khai báo thư viện nào: `requirements.txt`, `poetry.lock`, `Pipfile.lock`, `uv.lock` hoặc `pyproject.toml`. Hãy thêm một file. Nên dùng file lock có ghi rõ phiên bản, để Trivy thấy cả các thư viện được kéo theo gián tiếp. Nếu repo thật sự không dùng thư viện nào, đặt `TRIVY_REQUIRE_MANIFEST: false` trong `settings` của app.

### Gitleaks báo secret cũ trong lần chạy `full`

Đây đúng là mục đích của chế độ full: quét toàn bộ lịch sử git. Hãy đổi hoặc thu hồi secret đó. Sau đó xin exception theo `fingerprint` dạng `file:rule:line`, hoặc xoá secret khỏi lịch sử git nếu cần.

### `python: command not found`, hoặc `UsePythonVersion` lỗi trên máy agent riêng

Cài Python vào máy agent (xem [self-hosted-agents.md](self-hosted-agents.md)), hoặc dùng một image Docker có sẵn Python.

### `tool 'x' has no policy` hoặc `unknown tool`

Một công cụ được bật cho app nhưng chưa có mục `tools.<x>` trong `policies/security-gates.yaml`, hoặc chưa có thư mục `tools/<x>/`. Chạy `python tasks.py check` để xem lỗi đầy đủ.

### `generated pipelines are out of date` trong selftest

Ai đó đã sửa `apps/registry.yaml` mà chưa chạy `python tasks.py generate`, hoặc đã sửa tay file trong `apps/<app>/`. Chạy `python tasks.py generate` rồi commit lại.

### Không chọn được pipeline `sec-<app>-pr` trong Build Validation

Build Validation chỉ liệt kê pipeline nằm cùng project với repo. Pipeline của bạn đang ở project khác. Hãy tạo riêng `sec-<app>-pr` trong project của app, trỏ file YAML về cicd-security. Các pipeline `-full` và `-ci` vẫn để ở project của cicd-security (xem [setup-azure-devops.md](setup-azure-devops.md), mục 10).

### `TF401019` hoặc `repository ... does not exist or you do not have permissions` khi lấy code cicd-security

Build service của project chứa pipeline chưa có quyền đọc project hoặc repo bên kia. Cần cả hai quyền: *View project-level information* trên project kia (ví dụ thêm vào nhóm Readers) và quyền Read trên repo. Chỉ có quyền trên repo thì vẫn gặp lỗi TF401019.

Pipeline nào cần đọc repo nào:

- Pipeline của app và `sec-<app>-pr` (nằm ở project app) cần đọc `cicd-security`.
- `-ci` và `-full` (nằm ở project security) cần đọc repo app.

Xem [setup-azure-devops.md](setup-azure-devops.md), mục 4 và 10.

## Pipeline của app (envelope)

### `/errors/<tên-file>.yml: File not found` ngay khi bấm chạy

Envelope từ chối stage của bạn. Tên file trong thông báo chính là lý do:

- `stage-names-security_source-and-security_image-are-reserved.yml`: bạn đặt tên stage trùng tên dành riêng. Hãy đổi tên stage.
- `deployment-jobs-must-be-in-deployStages-not-buildStages.yml`: bạn đặt job `deployment:` trong `buildStages`. Hãy chuyển nó sang `deployStages`.

Xem [for-app-teams.md](for-app-teams.md#3-quy-tắc-cho-stage-của-bạn).

### `The 'buildStages' parameter is not a valid StageList` ... `File /templates/modules/... not found`

Bạn dùng một template của cicd-security trong `buildStages` hoặc `deployStages` mà đường dẫn thiếu dấu `/` ở đầu. Stage của bạn nằm bên trong `templates/envelope.yml`, nên Azure tìm file trong thư mục `templates/`. Hãy viết đường dẫn bắt đầu bằng `/`, ví dụ `- template: /modules/steps/save-image.yml@security`.

### `Expected a sequence`, hoặc lỗi ở `dependsOn`

`dependsOn` trong `buildStages` và `deployStages` phải viết dạng danh sách: `dependsOn: [build]`, không phải `dependsOn: build`.

### `application 'x' is not registered in cicd-security apps/registry.yaml`

`appName` bị gõ sai, hoặc app chưa được đăng ký. Liên hệ team Security.

### `this pipeline scans repository 'a/b' but appName 'x' is registered for 'c/d'`

`appName` phải là tên của chính repo này trong registry. Nếu repo vừa đổi tên hoặc chuyển sang project khác, team Security cần cập nhật `repository` hoặc `project` trong registry.

### `requires an image scan for <app>, but this pipeline publishes no image`

Registry đánh dấu app này bắt buộc có image (`image.required: true`). Thêm `/modules/steps/save-image.yml@security` (có dấu `/` ở đầu) vào job build image, và khai báo `imageArtifact` ([for-app-teams.md](for-app-teams.md#2-nếu-bạn-build-container-image)).

### `image.tar does not match the sha256 in image-metadata.json`

File image đã bị sửa hoặc bị publish lại sau bước `save-image`. Chỉ publish image bằng module `save-image`.

### `could not fetch refs/heads/main of the security repository - using the configuration of the pinned release`

Build service của project app không đọc được nhánh `main` của cicd-security, thường do thiếu quyền. Job vẫn chạy, nhưng dùng thiết lập đi kèm tag. Vì vậy exception và kill switch mới chưa có tác dụng. Cấp quyền **Read** trên cicd-security cho `<project app> Build Service (<org>)`.

### `... has schema version N, this envelope release supports M`

File thiết lập trên `main` đã đổi sang cấu trúc mới mà phiên bản envelope app đang dùng chưa hiểu. Job dùng thiết lập đi kèm phiên bản cũ và ghi cảnh báo. Hãy đổi `ref` của app sang phiên bản mới ([releasing.md](releasing.md)).

### `unknown tool 'x'` khi app dùng tag cũ

Registry trên `main` bật một công cụ mà phiên bản envelope của app chưa có. Hãy đổi `ref` của app sang phiên bản mới, hoặc chỉ bật công cụ đó cho các app đã dùng phiên bản mới.

### `CICD_SETTINGS_FILE is not set`

Một script scan chạy mà không có bước đọc thiết lập (resolve) trước đó. Lỗi này chỉ xảy ra khi bạn tự ghép các module theo cách khác envelope. Luôn dùng `modules/source-scan-job.yml` và `image-scan-job.yml`.
