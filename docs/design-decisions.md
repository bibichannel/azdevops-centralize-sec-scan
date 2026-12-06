# Các quyết định thiết kế

Trang này ghi lại các quyết định thiết kế quan trọng và lý do phía sau. Mỗi quyết định được ghi theo dạng ADR (Architecture Decision Record): bối cảnh, các lựa chọn đã cân nhắc, quyết định cuối cùng và cái giá phải trả.

Nếu gặp từ lạ, xem [trang thuật ngữ](glossary.md).

## ADR-1: Mọi công cụ scan chạy trong một job, mỗi công cụ là một step

### Bối cảnh

Mỗi lần scan phải làm bốn việc:

1. Xác định chính xác commit cần scan. Với PR, đó là commit gộp thử. Với push, đó là commit vừa được đẩy lên.
2. Chạy tất cả công cụ scan trên đúng commit đó.
3. Gom report của các công cụ lại.
4. Đưa ra một quyết định pass hoặc fail duy nhất. Với PR, quyết định này chính là kết quả của Build Validation.

Trong Azure Pipelines có ba cách tổ chức công việc này:

- A: một job, mỗi công cụ là một step. Đây là cách đang dùng.
- B: mỗi công cụ một job chạy song song, cộng thêm một job gate ở cuối.
- C: mỗi công cụ, hoặc mỗi giai đoạn, là một stage riêng.

So sánh với N là số công cụ:

| | A. 1 job, N step | B. N job song song + 1 job gate | C. Mỗi công cụ một stage |
|---|---|---|---|
| Số máy agent cần mỗi lần chạy | 1 | N + 1 | Từ N + 1 trở lên |
| Số lần lấy toàn bộ lịch sử git (`fetchDepth: 0`) | 1 | N + 1 | Từ N + 1 trở lên |
| Tải image Docker của công cụ | Dùng chung trên một máy | Mỗi job tải lại, vì máy của Microsoft luôn là máy mới | Như B |
| Mọi công cụ scan cùng một commit | Tự nhiên đúng | Phải truyền mã commit giữa các job và lấy lại đúng commit đó | Như B, phức tạp hơn |
| Report đến được gate | File trên cùng máy | Phải publish rồi tải artifact | Như B |
| Số parallel job bị chiếm | 1 | Tối đa N + 1 cùng lúc | Như B |
| Thời gian chạy | Tổng thời gian các công cụ | Thời gian của công cụ chậm nhất, cộng thời gian chuẩn bị | Lâu nhất |
| Độ phức tạp của YAML | Thấp | Trung bình | Cao |

### Quyết định: chọn A

1. Mỗi job cần một máy riêng. Trên máy của Microsoft, mỗi job là một máy ảo mới hoàn toàn. Job phải chờ tới lượt, khởi động máy, lấy lại toàn bộ lịch sử repo app, chạy lại `prepare-target.sh` và tải lại mọi image. Với 3 công cụ, phần chuẩn bị này lặp lại 4 lần. Trong khi đó, bản thân mỗi lần scan thường chỉ mất từ vài chục giây tới vài phút.
2. Scan cùng một commit là yêu cầu bảo mật, không chỉ để chạy nhanh hơn.
   - Commit gộp thử của PR (`refs/pull/<id>/merge`) thay đổi mỗi khi developer đẩy thêm code, hoặc khi `main` thay đổi.
   - Nếu tách job, job Gitleaks có thể scan commit X, còn job Semgrep khởi động sau một phút lại scan commit Y. Khi đó gate tổng hợp kết quả của hai commit khác nhau.
   - Trong một job, `prepare-target.sh` chỉ chạy một lần. Mọi công cụ scan cùng một thư mục, kể cả sau bước gỡ các file ignore.
3. Parallel job có giới hạn và tốn tiền.
   - Một công ty thường chỉ có vài parallel job. Với project private, gói miễn phí của Microsoft chỉ có 1.
   - Nếu mỗi lần chạy chiếm 4 job, hàng đợi của mọi team đều dài ra.
   - Chạy song song chỉ nhanh hơn khi luôn có job rảnh.
4. Gate cần đủ mọi report. Trong một job, report chỉ là các file trong thư mục `$(REPORT_DIR)`. Nếu tách job, phải publish rồi tải artifact, đặt `dependsOn` cho mọi job, và xử lý trường hợp một job bị bỏ qua hoặc bị huỷ.
5. Vẫn chạy được mọi công cụ kể cả khi một công cụ lỗi. Mỗi step có điều kiện `condition: and(succeededOrFailed(), eq(variables['SCAN_PREPARED'], 'true'))`, nên step sau vẫn chạy dù step trước fail. Gate mới là nơi quyết định. Nếu một công cụ bị crash, gate fail nhờ file `<tool>.status`.
6. Stage dành cho việc khác.
   - Stage hợp với các giai đoạn có môi trường, bước duyệt hoặc kiểm tra khác nhau (build, test, deploy), hoặc khi cần chạy lại riêng một stage deploy bị lỗi.
   - Một lần scan không có những đặc điểm đó. Tách stage chỉ tốn thêm máy, thêm thời gian và làm giao diện rối hơn.
   - Build Validation cũng chỉ nhìn kết quả của cả pipeline.

### Cái giá chấp nhận

- Thời gian chạy bằng tổng thời gian các công cụ, vì chúng chạy lần lượt. Với bộ công cụ hiện tại (secret, SAST, SCA), thời gian này chấp nhận được.
- Mọi công cụ dùng chung một giới hạn thời gian (`timeoutInMinutes`) và một máy. Nếu máy chết, cả lần scan phải chạy lại.

### Khi nào nên chuyển sang B

- Khi thêm một công cụ nặng, ví dụ CodeQL cần build code, hoặc DAST, khiến tổng thời gian vượt mức developer chấp nhận được. Mức này thường khoảng 10 tới 15 phút cho một PR.
- Khi một công cụ cần loại máy khác: Windows, nhiều RAM, hoặc có quyền mạng đặc biệt.
- Khi có đủ parallel job, ví dụ có một pool máy riêng lớn.

Kiến trúc hiện tại đã chuẩn bị sẵn cho việc chuyển đổi. Mỗi công cụ đã là một đơn vị độc lập: `run-tool.sh <tool>` ghi kết quả vào `$REPORT_DIR/<tool>.json` và `.status`, còn gate chỉ đọc thư mục report. Khi chuyển, chỉ cần sửa `modules/source-scan-job.yml`:

1. Một job `prepare` chạy `prepare-target.sh`, rồi xuất `SCAN_TARGET_SHA`, `SCAN_HISTORY_RANGE`, `SCAN_BASELINE_SHA` làm biến đầu ra cho các job sau.
2. Mỗi công cụ một job, sinh từ thư mục `tools/` giống như `modules/generated/`, với `dependsOn: prepare`. Job lấy code app, chuyển sang đúng commit `$SCAN_TARGET_SHA` (không tính lại từ tên nhánh), chạy `run-tool.sh`, rồi publish `$REPORT_DIR` thành artifact `report-<tool>`.
3. Một job `gate` có `dependsOn` tới mọi job công cụ và `condition: succeededOrFailed()`. Job này tải mọi artifact `report-*` rồi chạy `security_gate.py`.

Công cụ, policy, exception và registry không cần đổi gì.

### Trong envelope

Envelope (ADR-5) dùng đúng module này (`modules/source-scan-job.yml`) làm stage `security_source`. Bên trong stage, ADR-1 vẫn áp dụng: một job, mỗi công cụ một step.

## ADR-2: Pipeline của team Security được sinh tự động

Azure DevOps yêu cầu tên repo (`resources.repositories[].name`) và trigger của nó phải viết cố định trong file YAML. Không dùng được biến hay tham số template ở đây. Vì vậy mỗi app cần các file pipeline riêng cho các pipeline của team Security:

- `security-pr.yml`: kiểm tra PR.
- `security-full.yml`: full scan hằng tuần.
- `security-ci.yml`: scan mỗi lần push, chỉ cho app `pipeline: managed`.

Các file này được sinh từ `apps/registry.yaml`. Chúng chỉ chứa khai báo repo và `appName`. Pipeline `selftest` kiểm tra chúng luôn khớp với registry.

Công cụ và thiết lập không được ghi vào các file này. Chúng được đọc từ registry lúc chạy (ADR-6). Nhờ vậy, đổi thiết lập không cần sinh lại pipeline.

Phương án đã loại: dùng một pipeline chung, khai báo mọi repo, rồi lúc chạy chọn repo dựa trên `resources.triggeringAlias`. Lý do loại:

- Lịch sử chạy của mọi team bị trộn vào một chỗ.
- Một pipeline có quyền đọc mọi repo.
- Logic chọn repo lúc chạy phức tạp hơn.
- Danh sách repo vẫn phải viết cố định.

## ADR-3: Mỗi công cụ là một plugin, gate hiểu chuẩn SARIF

Mỗi công cụ là một thư mục `tools/<name>/`. Gate đọc biến `TOOL_FORMAT` để biết định dạng report. Nếu công cụ xuất report theo SARIF, một chuẩn mà hầu hết công cụ scan đều hỗ trợ, thì không cần viết thêm code nào.

Riêng Gitleaks, Semgrep và Trivy vẫn có bộ đọc report riêng. Lý do là report gốc của chúng có nhiều thông tin hơn SARIF, ví dụ tên thư viện, phiên bản đã vá, và fingerprint ổn định.

Công cụ chưa có policy thì không được chạy. Gate fail, và `python tasks.py check` cũng báo lỗi.

## ADR-4: Team app tự build image, team Security chỉ scan file image

Phiên bản trước để team Security build image: pipeline của team Security chạy `docker build` theo Dockerfile khai báo trong registry. Cách này bị bỏ vì hai lý do:

- Team Security không biết, và cũng không nên quyết định, team app build image thế nào. Mỗi team có thể dùng build nhiều bước, tham số build, secret lúc build, buildx, hoặc không dùng Dockerfile.
- Image do team Security build không phải là image được đem đi deploy.

Cách làm hiện tại: team app tự build trong `buildStages`, rồi lưu image bằng `modules/steps/save-image.yml` (`docker save` kèm mã sha256). Stage `security_image` scan đúng file đó và chặn deploy nếu có lỗi. Registry chỉ giữ một quyết định của team Security: app có bắt buộc phải có image hay không (`image.required`). Chi tiết ở [image-scanning.md](image-scanning.md).

## ADR-5: Envelope dùng `extends`, module bảo mật dùng chung, và compliance audit

### Bối cảnh

Mô hình đầu tiên để team Security sở hữu toàn bộ pipeline pr, ci và full của mọi app. Mô hình này chặn được việc gộp code, nhưng không gắn được vào bước build và deploy của team app. Có ba vấn đề:

- Team app không thấy pipeline của mình.
- Không có chỗ nào để nói "không deploy khi có lỗi bảo mật".
- Team Security phải tự đoán cách build từng app.

### Quyết định

1. Envelope: mọi pipeline của app phải `extends: templates/envelope.yml@security`. Envelope nhận các tham số `buildStages`, `deployStages` (đều có kiểu `stageList`), `imageArtifact` và `appName`. Sau đó envelope:
   - Đặt `security_source` lên đầu.
   - Thêm `security_source` vào `dependsOn` của mọi stage build, và bọc `condition` của chúng bằng `succeeded('security_source')`.
   - Đặt `security_image` sau mọi stage build.
   - Thêm cả hai stage bảo mật vào `dependsOn` và `condition` của các stage deploy.
   - Từ chối ngay lúc dựng pipeline nếu stage dùng tên dành riêng, hoặc có job `deployment` trong `buildStages`.

   Đây là mẫu `stageList` kết hợp `${{ each pair in stage }}` mà tài liệu của Microsoft mô tả cho template bảo mật.
2. Module dùng chung: envelope và các pipeline của team Security dùng chung `modules/source-scan-job.yml` và `image-scan-job.yml`. Vì vậy scan ở PR gate và scan trong pipeline của app là cùng một logic.
3. Kiểm tra việc dùng envelope, vì envelope chỉ bảo vệ pipeline có dùng nó:
   - Team Security là người duyệt bắt buộc cho `/azure-pipelines.yml` của app.
   - Required template check trên environment và service connection. Lớp này chặn từ trước.
   - Compliance audit hằng ngày qua REST API. Audit đọc cả YAML sau khi Azure đã dựng xong pipeline (preview API), lần chạy gần nhất, branch policy và các repo chưa đăng ký. Lớp này phát hiện sau khi chuyện đã xảy ra.
4. Giữ PR gate do team Security sở hữu (`sec-<app>-pr`). File YAML của nó không nằm trong repo app, nên vẫn đáng tin kể cả khi file pipeline của app bị sửa.

### Đối chiếu với thực tế

- Microsoft, trong chương trình Secure Future Initiative, cho biết phần lớn pipeline production của họ chạy trên các template được quản lý tập trung. Các template này chèn sẵn bước phân tích code, SBOM và kiểm tra tuân thủ.
- Mẫu envelope dùng `stages` kiểu `stageList` để buộc mọi stage chờ stage scan là mẫu phổ biến trong tài liệu và các bài viết về Azure Pipelines năm 2026.
- LinkedIn mô tả mô hình cho GitHub Actions gồm: file workflow "stub" đặt trong mỗi repo, hệ thống phát hiện thay đổi, tự đăng ký repo mới, kill switch nhiều cấp và thu thập số liệu. Repo này có đủ các thành phần tương ứng: file mẫu sinh tự động, compliance audit, kiểm tra `unregistered`, `switches.yaml` và `metrics.json`.
- Sự cố GhostAction (tháng 9 năm 2025) chèn workflow độc hại vào hàng trăm repo. Nó cho thấy file pipeline trong repo app là một điểm dễ bị tấn công. Đó là lý do có người duyệt bắt buộc trên file pipeline, và audit có mục `pipeline-changes`.

### Cái giá chấp nhận

- Stage không khai báo `dependsOn` chỉ chờ `security_source`, nên các stage đó chạy song song. Nếu cần chạy theo thứ tự, team phải ghi `dependsOn` rõ ràng.
- Envelope không phải môi trường cách ly hoàn toàn. Người có quyền sửa pipeline và quyền quản trị project vẫn có thể phá. Bảo vệ cuối cùng là các lớp mà họ không sửa được (mục 3 và 4 ở trên).

## ADR-6: Thiết lập được đọc lúc chạy, từ nhánh `main`

Pipeline của app chỉ khai báo `appName`. Bước đầu tiên của mọi job bảo mật (`modules/steps/resolve.yml`) làm hai việc:

1. `load-config.sh` lấy `apps/registry.yaml` và thư mục `policies/` từ nhánh `main` của cicd-security. Trong khi đó, code (template, script, công cụ) vẫn là bản tại tag mà app dùng.
2. `resolve_app.py` làm các việc sau:
   - So `appName` với URL của repo đang chạy.
   - Chọn công cụ cần chạy, bỏ những công cụ bị kill switch tắt.
   - Chọn chế độ pr hoặc ci dựa trên lý do pipeline được chạy (`Build.Reason`).
   - Ghi mọi thiết lập mà công cụ scan sẽ đọc vào một file (`CICD_SETTINGS_FILE`).

   Các script scan nạp lại file này ngay trước khi chạy. Vì vậy biến do pipeline của app đặt vào sẽ bị ghi đè.

Vì sao làm vậy: một exception, một kill switch hay một policy chặt hơn phải có hiệu lực ngay lần chạy sau. Không thể chờ hàng chục team đổi tag. Ngược lại, thay đổi về logic (template, script) đi theo tag, để không làm hỏng mọi pipeline cùng lúc.

Mỗi file thiết lập có trường `version`. Nếu một phiên bản envelope cũ gặp file có cấu trúc mới, nó dùng thiết lập đi kèm chính nó và ghi cảnh báo, thay vì làm fail mọi pipeline ([releasing.md](releasing.md)).

Hệ quả: danh sách step cho công cụ được sinh sẵn cho mọi plugin (`modules/generated/*-tools.yml`). Mỗi step chỉ chạy nếu công cụ có trong biến `SCAN_TOOLS_PADDED` lúc chạy. Template không đọc được file lúc Azure dựng pipeline, nên đây là cách duy nhất để danh sách công cụ được quyết định lúc chạy.

## ADR-7: Kill switch và số liệu

Mọi hệ thống chặn tập trung đều cần một cách tắt khẩn cấp có kiểm soát. Nếu không có, khi công cụ scan hỏng, áp lực từ các team sẽ dẫn tới việc gỡ hẳn bước kiểm tra bảo mật.

`policies/switches.yaml` cho phép chuyển một rule, một công cụ hoặc một app sang chế độ audit, hoặc tắt hẳn một công cụ hay một rule. Mỗi switch phải có người duyệt, có hạn tối đa 30 ngày, và không tắt được hành vi "lỗi thì chặn" của gate. Switch đang dùng hiện trong summary, trong `metrics.json` và trong compliance audit.

Mỗi lần gate chạy, nó ghi file `metrics.json`: app nào, scan gì, chế độ nào, quyết định ra sao, thời gian từng công cụ, phiên bản envelope và các switch đang dùng. Compliance audit ghi kết quả và thời gian của các stage bảo mật trong lần chạy gần nhất của mỗi app. Hai nguồn này đủ để theo dõi thời gian scan, tỷ lệ fail và việc dùng switch, mà không cần dựng thêm hệ thống nào.
