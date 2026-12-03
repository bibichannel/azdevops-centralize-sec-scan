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

Kiến trúc hiện tại đã chuẩn bị sẵn cho việc chuyển đổi này. Mỗi tool đã là một đơn vị độc lập (`run-tool.sh <tool>` → `$REPORT_DIR/<tool>.json` + `.status`), và gate chỉ đọc thư mục report. Khi chuyển, chỉ cần đổi `templates/security-scan.yml`:

1. Job `prepare`: chạy `prepare-target.sh`, xuất `SCAN_TARGET_SHA`, `SCAN_HISTORY_RANGE`, `SCAN_BASELINE_SHA` làm **output variable**.
2. `${{ each tool }}` → mỗi tool một job, `dependsOn: prepare`. Job checkout app, `git checkout $SCAN_TARGET_SHA` (không resolve lại ref), chạy `run-tool.sh`, publish `$REPORT_DIR` thành artifact `report-<tool>`.
3. Job `gate`: `dependsOn` tất cả job tool, `condition: succeededOrFailed()`, download mọi artifact `report-*` rồi chạy `security_gate.py`.

Tool, policy, exception và registry không cần đổi gì.

### Dùng như một stage trong pipeline khác

`templates/security-scan.yml` là **jobs template**, nên một team có thể nhúng nó thành một stage trong pipeline build/deploy của họ:

```yaml
stages:
  - stage: Security
    jobs:
      - template: templates/security-scan.yml@sec
        parameters: { mode: ci, app: { name: dev-02, defaultBranch: main } }
  - stage: Deploy
    dependsOn: Security
```

Cách này hữu ích để chặn deploy. Nhưng cơ chế chặn **merge** vẫn phải là Build Validation trỏ vào pipeline của sec-01, vì pipeline của team do team tự sửa được.

## ADR-2: Mỗi app có 3 pipeline mỏng được sinh tự động

Azure DevOps yêu cầu `resources.repositories[].name` và `trigger` của nó phải được viết cố định trong YAML (không dùng được biến hay template parameter). Vì vậy mỗi app cần file pipeline riêng.

Để tránh lặp code, các file này được sinh từ `apps/registry.yaml` và `selftest` kiểm tra chúng luôn đồng bộ. Lợi ích đi kèm: lịch sử run, quyền truy cập và notification được tách theo từng app. Xem thêm [scaling.md](scaling.md).

**Phương án đã loại:** một pipeline dùng chung, khai báo mọi repo làm resource và chọn checkout theo `resources.triggeringAlias`. Lý do loại:
- Lịch sử run của mọi team trộn lẫn.
- Một pipeline có quyền đọc mọi repo.
- Logic chọn repo lúc runtime phức tạp hơn.
- Danh sách repo vẫn phải viết cố định ở hai chỗ.

## ADR-3: Tool là plugin, gate hiểu SARIF

Mỗi tool là một folder `tools/<name>/`. Gate đọc `TOOL_FORMAT`, và với `sarif` (chuẩn OASIS mà hầu hết scanner đều hỗ trợ) thì không cần viết thêm code. Parser riêng chỉ được giữ cho Gitleaks, Semgrep và Trivy vì report gốc của chúng chi tiết hơn (package, fixed version, fingerprint ổn định).

Tool chưa có policy thì không được chạy: gate fail closed, và `python tasks.py check` cũng báo lỗi.

## ADR-4: Flow có build image thì dùng stage (source → build → image)

Ở ADR-1, một lần scan chỉ có **một commit** và **một quyết định**, nên tách job hay stage chỉ thêm overhead và có nguy cơ các tool scan lệch commit.

Flow `source scan → gate → build image → scan image → gate` là bài toán khác:
- Gồm các **giai đoạn khác nhau**, giai đoạn sau dùng **sản phẩm** của giai đoạn trước (image).
- Giai đoạn sau **chỉ được chạy khi gate trước pass**.
- Khi mở rộng sau này, có thể thêm environment, approval và deploy.

Đó đúng là việc stage được thiết kế để làm, nên `templates/secure-build.yml` dùng 3 stage tuần tự. Bên trong mỗi stage vẫn giữ nguyên ADR-1: **một job, nhiều step**.

Tính nhất quán vẫn được giữ qua ranh giới stage:
- Stage 2 checkout `SCAN_TARGET_SHA`, output variable của Stage 1. Không resolve lại ref.
- Stage 3 scan chính file `image.tar` do Stage 2 build, nhận qua pipeline artifact.

Chi tiết: [image-scanning.md](image-scanning.md).
