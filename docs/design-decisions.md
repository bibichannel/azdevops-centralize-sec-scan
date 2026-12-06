# Design decisions

## ADR-1: Một job, mỗi tool là một step (không tách job hay stage)

### Bối cảnh

Mỗi lần chạy cần làm 4 việc:
1. Xác định chính xác commit cần scan (PR merge commit, commit vừa push).
2. Chạy N scanner trên **đúng commit đó**.
3. Gom report.
4. Đưa ra quyết định pass/fail duy nhất. Với PR, quyết định này chính là status của Build Validation.

Có 3 cách tổ chức trong Azure Pipelines:

| | A. 1 job, N step *(đang dùng)* | B. N job song song + 1 job gate | C. Stage cho từng tool / từng giai đoạn |
|---|---|---|---|
| Số agent cấp phát mỗi lần chạy | 1 | N + 1 | ≥ N + 1 |
| Checkout full history (`fetchDepth: 0`) | 1 lần | N + 1 lần | ≥ N + 1 lần |
| Pull image Docker | dùng chung cache trên 1 máy | mỗi job pull lại (hosted agent luôn là VM mới) | như B |
| Mọi tool scan cùng một commit | hiển nhiên đúng | phải truyền SHA qua output variable và checkout lại đúng SHA | như B, phức tạp hơn |
| Report đến được gate | file local | publish + download artifact | như B |
| Tiêu thụ parallel job | 1 slot | tối đa N + 1 slot cùng lúc | như B |
| Thời gian chạy (wall-clock) | tổng thời gian các tool | thời gian tool chậm nhất + overhead | lâu nhất |
| Độ phức tạp YAML | thấp | trung bình | cao |

### Quyết định: A

1. **Job là đơn vị cấp phát agent.** Mỗi job trên Microsoft-hosted agent là một VM mới hoàn toàn. Job phải chờ queue, khởi động, checkout lại repo app với toàn bộ history, chạy lại `prepare-target.sh` và pull lại toàn bộ image. Với 3 tool, phần overhead này lặp lại 4 lần, trong khi bản thân mỗi lần scan thường chỉ mất vài chục giây đến vài phút.
2. **Nhất quán là yêu cầu bảo mật, không chỉ là tối ưu.**
   - `refs/pull/<id>/merge` thay đổi mỗi khi dev push thêm hoặc khi `main` thay đổi.
   - Nếu tách job, job Gitleaks có thể scan merge commit X trong khi job Semgrep (khởi động sau 1 phút) scan merge commit Y. Kết quả gate khi đó là tổng hợp của hai commit khác nhau.
   - Trong một job, `prepare-target.sh` chạy **một lần**, và mọi tool scan cùng một cây thư mục, kể cả bước vô hiệu hoá file suppress.
3. **Parallel job là tài nguyên có giới hạn và tính phí.**
   - Tổ chức thường chỉ có vài slot. Với project private, gói miễn phí của Microsoft-hosted chỉ có 1 slot.
   - Khi có N app repo, fan-out mỗi lần chạy thành 4 job sẽ làm hàng đợi của **mọi team** dài ra.
   - Fan-out chỉ nhanh hơn khi luôn có slot rảnh.
4. **Gate cần mọi report.** Trong một job, report chỉ là các file trong `$(REPORT_DIR)`. Nếu tách job, phải publish/download artifact, đặt `dependsOn` cho mọi job, và xử lý trường hợp một job bị skip hoặc cancel.
5. **"Chạy hết tool kể cả khi một tool lỗi" vẫn làm được với step.** Mỗi step có `condition: and(succeededOrFailed(), eq(variables['SCAN_PREPARED'], 'true'))`, và gate mới là nơi quyết định. Nếu một tool crash, gate sẽ fail closed nhờ file `<tool>.status`.
6. **Stage dành cho việc khác.**
   - Stage phù hợp với các giai đoạn có môi trường, approval hoặc check khác nhau (build → test → deploy), hoặc khi cần "rerun failed stage" cho deploy.
   - Một lần scan không có những yếu tố đó. Stage chỉ thêm agent, thêm thời gian và làm UI rối hơn.
   - Build Validation cũng chỉ nhìn kết quả của toàn pipeline.

### Đánh đổi chấp nhận

- **Wall-clock time** là tổng thời gian các tool (chạy tuần tự). Với bộ hiện tại (secrets + SAST + SCA) thời gian này chấp nhận được.
- Toàn bộ dùng chung một `timeoutInMinutes` và một agent. Nếu agent chết thì cả lần scan phải chạy lại.

### Khi nào nên chuyển sang B (fan-out job)

- Thêm tool **nặng**, ví dụ CodeQL cần build, scan container image sau khi build, hoặc DAST, khiến tổng thời gian vượt mức chấp nhận được với dev (thường khoảng 10–15 phút cho một PR).
- Một tool cần **agent khác** (Windows, nhiều RAM, có quyền mạng đặc biệt).
- Có đủ parallel job (self-hosted pool lớn).

Kiến trúc hiện tại đã chuẩn bị sẵn cho việc chuyển đổi này. Mỗi tool đã là một đơn vị độc lập (`run-tool.sh <tool>` → `$REPORT_DIR/<tool>.json` + `.status`), và gate chỉ đọc thư mục report. Khi chuyển, chỉ cần đổi `modules/source-scan-job.yml`:

1. Job `prepare`: chạy `prepare-target.sh`, xuất `SCAN_TARGET_SHA`, `SCAN_HISTORY_RANGE`, `SCAN_BASELINE_SHA` làm **output variable**.
2. Mỗi tool một job (sinh từ `tools/` như `modules/generated/`), `dependsOn: prepare`. Job checkout app, `git checkout $SCAN_TARGET_SHA` (không resolve lại ref), chạy `run-tool.sh`, publish `$REPORT_DIR` thành artifact `report-<tool>`.
3. Job `gate`: `dependsOn` tất cả job tool, `condition: succeededOrFailed()`, download mọi artifact `report-*` rồi chạy `security_gate.py`.

Tool, policy, exception và registry không cần đổi gì.

### Trong envelope

Envelope (ADR-5) dùng đúng module này (`modules/source-scan-job.yml`) làm stage `security_source`. ADR-1 vẫn áp dụng bên trong stage: một job, mỗi tool một step.

## ADR-2: Pipeline do security sở hữu được sinh tự động

Azure DevOps yêu cầu `resources.repositories[].name` và `trigger` của nó phải được viết cố định trong YAML (không dùng được biến hay template parameter). Vì vậy mỗi app cần file pipeline riêng cho các pipeline do Security sở hữu: `security-pr.yml` (PR gate), `security-full.yml` (full scan hằng tuần), và `security-ci.yml` cho app `pipeline: managed`.

Các file này được sinh từ `apps/registry.yaml`, chỉ chứa resource và `appName`; `selftest` kiểm tra chúng luôn đồng bộ. **Tool và settings không được ghi vào file**: chúng được đọc từ registry lúc chạy (ADR-6), nên đổi cấu hình không cần sinh lại pipeline.

**Phương án đã loại:** một pipeline dùng chung, khai báo mọi repo làm resource và chọn checkout theo `resources.triggeringAlias`. Lý do loại: lịch sử run của mọi team trộn lẫn; một pipeline có quyền đọc mọi repo; logic chọn repo lúc runtime phức tạp hơn; danh sách repo vẫn phải viết cố định.

## ADR-3: Tool là plugin, gate hiểu SARIF

Mỗi tool là một folder `tools/<name>/`. Gate đọc `TOOL_FORMAT`, và với `sarif` (chuẩn OASIS mà hầu hết scanner đều hỗ trợ) thì không cần viết thêm code. Parser riêng chỉ được giữ cho Gitleaks, Semgrep và Trivy vì report gốc của chúng chi tiết hơn (package, fixed version, fingerprint ổn định).

Tool chưa có policy thì không được chạy: gate fail closed, và `python tasks.py check` cũng báo lỗi.

## ADR-4: Team app build image, Security chỉ scan artifact

Phiên bản trước để Security build image (`docker build` trong pipeline của Security, theo Dockerfile khai báo trong registry). Cách đó bị bỏ vì:
- Security không biết và không nên quyết định team build thế nào (multi-stage, build args, secret khi build, buildx, image không dùng Dockerfile...).
- Image mà Security build không phải image được deploy.

Thay vào đó team build trong `buildStages` và publish image bằng `modules/steps/save-image.yml` (`docker save` + sha256). Stage `security_image` scan artifact đó và chặn deploy. Registry chỉ giữ một quyết định của Security: app có **bắt buộc** có image hay không (`image.required`). Chi tiết: [image-scanning.md](image-scanning.md).

## ADR-5: Envelope `extends` + module bảo mật + compliance audit

### Bối cảnh

Mô hình đầu tiên (Security sở hữu toàn bộ pipeline pr/ci/full của mọi app) chặn được merge nhưng không gắn được vào build/deploy của team: team không thấy pipeline của mình, không có chỗ để "không deploy khi có lỗi bảo mật", và Security phải đoán cách build từng app.

### Quyết định

1. **Envelope:** mọi pipeline của app `extends: templates/envelope.yml@security`. Envelope nhận `buildStages`, `deployStages` (kiểu `stageList`), `imageArtifact`, `appName`, rồi:
   - đặt `security_source` đầu tiên,
   - ghép `security_source` vào `dependsOn` của mọi stage build và bọc `condition` bằng `succeeded('security_source')`,
   - đặt `security_image` sau mọi stage build,
   - ghép cả hai stage bảo mật vào `dependsOn`/`condition` của stage deploy,
   - từ chối lúc compile: tên stage dành riêng, job `deployment` trong `buildStages`.
   Đây là mẫu `stageList` + `${{ each pair in stage }}` mà tài liệu Microsoft mô tả cho template bảo mật.
2. **Module:** envelope và pipeline do security sở hữu dùng chung `modules/source-scan-job.yml` / `image-scan-job.yml`, nên một lần scan ở PR gate và ở pipeline của app là cùng một logic.
3. **Kiểm tra việc sử dụng** (envelope chỉ bảo vệ pipeline dùng nó):
   - Required reviewer (Security) trên `/azure-pipelines.yml` của app.
   - Required template check trên environment / service connection (chặn trước).
   - Compliance audit hằng ngày qua REST API, gồm cả YAML **đã expand** (preview API), lần chạy gần nhất (timeline), branch policy và repo chưa đăng ký (phát hiện sau).
4. **Giữ PR gate do Security sở hữu** (`sec-<app>-pr`): YAML không nằm trong repo app, nên vẫn đáng tin ngay cả khi file pipeline của app bị sửa.

### Đối chiếu thực tế

- Microsoft (Secure Future Initiative) báo cáo phần lớn pipeline production của họ chạy trên *governed templates* được quản lý tập trung, chèn sẵn static analysis, SBOM và compliance gate.
- Mẫu envelope với `stages` dạng `stageList` buộc phụ thuộc vào stage scan là mẫu phổ biến trong tài liệu và bài viết 2026 về Azure Pipelines.
- LinkedIn mô tả mô hình workflow "stub" + hệ thống quản lý drift + tự onboard repo mới + kill switch nhiều cấp + telemetry cho GitHub Actions; repo này có đủ các thành phần tương ứng (stub sinh tự động, compliance audit, `unregistered`, `switches.yaml`, `metrics.json`).
- Sự cố GhostAction (09/2025, workflow độc được chèn vào hàng trăm repo) cho thấy file pipeline trong repo app là bề mặt tấn công: lý do có required reviewer trên file pipeline và audit `pipeline-changes`.

### Đánh đổi

- Stage không khai báo `dependsOn` chỉ phụ thuộc `security_source` (chạy song song với nhau). Team phải ghi `dependsOn` rõ ràng nếu cần thứ tự.
- Envelope không phải sandbox: người có quyền sửa pipeline và quyền admin project vẫn có thể phá. Bảo đảm cuối cùng là các lớp mà họ không sửa được (mục 3, 4).

## ADR-6: Cấu hình được giải quyết lúc chạy, từ `main`

Pipeline của app chỉ truyền `appName`. Bước đầu của mọi job bảo mật (`modules/steps/resolve.yml`):
1. `load-config.sh` lấy `apps/registry.yaml` + `policies/` từ `main` của cicd-security, trong khi code (template, script, tool) là bản ở tag mà app pin.
2. `resolve_app.py` đối chiếu `appName` với URL repo đang chạy, chọn tool (trừ tool bị switch `off`), chế độ (pr/ci theo `Build.Reason`), và ghi **mọi** setting mà scanner đọc vào một file (`CICD_SETTINGS_FILE`). Script scan nạp lại file này ngay trước khi chạy, nên biến bị tiêm từ pipeline của app bị ghi đè.

Vì sao: một exception, một kill switch hay một policy chặt hơn phải có hiệu lực ở lần chạy tiếp theo, không thể chờ hàng chục team đổi tag. Ngược lại, thay đổi về logic (template, script) đi theo tag để không làm hỏng mọi pipeline cùng lúc. Cấu hình có `version`; release cũ gặp schema mới thì dùng cấu hình của chính nó (warning) thay vì fail mọi pipeline ([releasing.md](releasing.md)).

Hệ quả: danh sách step scanner được sinh sẵn cho **mọi** plugin (`modules/generated/*-tools.yml`), mỗi step chỉ chạy khi tool có trong `SCAN_TOOLS_PADDED` lúc chạy. Template expression không đọc được file lúc compile, nên đây là cách duy nhất để danh sách tool là dữ liệu runtime.

## ADR-7: Kill switch và telemetry

Mọi hệ thống chặn tập trung đều cần cách tắt khẩn cấp có kiểm soát; nếu không, khi scanner hỏng, áp lực sẽ dẫn tới việc gỡ hẳn security gate. `policies/switches.yaml` cho phép hạ một rule/tool/app xuống audit hoặc tắt một tool/rule, có người duyệt, tối đa 30 ngày, và **không** tắt được fail-closed. Switch hiện trong summary, `metrics.json` và compliance audit.

Mỗi lần gate chạy ghi `metrics.json` (app, target, mode, quyết định, thời gian từng tool, version envelope, switch đang dùng); compliance audit ghi kết quả và thời gian của stage bảo mật trong lần chạy gần nhất của mỗi app. Hai nguồn này đủ để theo dõi thời gian scan, tỷ lệ fail và việc dùng switch mà không cần thêm hạ tầng.
