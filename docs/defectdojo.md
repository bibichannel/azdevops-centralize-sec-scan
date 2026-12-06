# DefectDojo: nơi tập trung findings

Mỗi job bảo mật, ngay sau gate, gửi report gốc của từng scanner sang [DefectDojo](https://github.com/DefectDojo/django-DefectDojo) (mã nguồn mở). Security team có một chỗ xem toàn bộ app: findings đang mở, đã xử lý, đánh dấu false positive, theo dõi hạn xử lý. Không phải mở từng run.

```
security job (source / image)
  scan -> gate -> "Send findings to DefectDojo" -> publish reports
                     │  POST /api/v2/reimport-scan/ (một request cho mỗi tool)
                     ▼
  DefectDojo:  product type  cisd-security
                 └ product      app-01                 (một product cho mỗi app)
                     └ engagement   main               (trạng thái của default branch)
                         ├ test  gitleaks
                         ├ test  semgrep
                         ├ test  trivy
                         └ test  trivy-image
```

## Gửi những gì, khi nào

| Run | Gửi? | Lý do |
|---|---|---|
| Full scan hằng tuần (`sec-<app>-full`) | Có, mọi tool, **đóng** finding đã hết | Report đầy đủ |
| Push lên **default branch** (pipeline app / `sec-<app>-ci`) | Có | Đây là code đã merge |
| Pull request, nhánh feature | Không | Code chưa merge; đưa vào sẽ làm nhiễu trạng thái của `main` |

- **Đồng bộ, không nhân bản:** mỗi lần là một *reimport* vào cùng test. Finding đã có thì cập nhật, finding không còn trong report thì được **đóng**, nhưng chỉ khi report đó phủ toàn bộ (`TOOL_SCOPE` trong `tools/<tool>/tool.env`):
  - `trivy`, `trivy-image`, `checkov`: luôn đầy đủ.
  - `semgrep`: đầy đủ khi không chạy diff-aware (default branch, full scan).
  - `gitleaks`: trên một lần push chỉ quét các commit mới, nên chỉ **thêm** finding. Full scan hằng tuần mới đóng các secret đã xử lý.
- **Không gửi report của scanner bị lỗi**, vì report dở dang sẽ đóng nhầm finding.
- **Không ảnh hưởng gate:** bước này chạy sau gate với `continueOnError`. DefectDojo không truy cập được thì run báo *partially succeeded* kèm cảnh báo, nhưng quyết định pass/fail không đổi.
- Mỗi lần gửi kèm commit, build id, link repo và tag `cisd-security,<source|image>,<mode>`.

### Context thêm vào sau mỗi lần import

Parser của DefectDojo chỉ biết nội dung report, nên `scripts/defectdojo_import.py` bổ sung:

| Ở đâu | Thêm gì |
|---|---|
| Product | Mô tả: project / repository Azure DevOps, default branch; tag `cisd-security`, `azdo-<project>` |
| Engagement `<default branch>` | `branch_tag`, `commit_hash`, `build_id`, link repo, link tới **run mới nhất** |
| Finding (mỗi lần) | Tag `gate-blocking` / `gate-warning` / `gate-info` / `gate-suppressed` theo quyết định của gate ở lần quét này, và `target-source` / `target-image` |
| Finding (lần đầu thấy) | Một note `[cisd-security]`: quyết định gate và policy của tool, exception đang áp dụng, link **file:dòng tại đúng commit đã quét**, link commit, link pipeline run, cách xin exception |

- Lọc trong DefectDojo theo tag `gate-blocking` để thấy đúng những gì đang chặn merge/deploy.
- Thông tin theo từng run chỉ nằm ở tag / note / engagement, **không** sửa title/description của finding, để deduplication của DefectDojo không bị ảnh hưởng.
- Giới hạn do bản thân scanner: Trivy (fs/image) không có số dòng, chỉ có file manifest (`requirements.txt`) hoặc layer; Gitleaks che secret; Semgrep bản OSS có thể không kèm đoạn code (`requires login`), nên link file:dòng là cách xem code.

## 1. Dựng DefectDojo (thử trên `ubuntu-01`)

Theo hướng dẫn Docker chính thức của DefectDojo (`readme-docs/DOCKER.md` trong repo của họ):

```bash
git clone https://github.com/DefectDojo/django-DefectDojo.git
cd django-DefectDojo
docker/setEnv.sh release
docker compose up -d
docker compose logs initializer | grep "Admin password:"    # đợi initializer chạy xong
```

- Giao diện: `http://<IP của ubuntu-01>:8080`, đăng nhập `admin` với mật khẩu ở trên.
- Cần Docker và Docker Compose v2. Kiểm tra lại lệnh với README của phiên bản bạn clone, vì DefectDojo thay đổi khá thường xuyên.
- Dùng **IP hoặc tên máy** chứ không dùng `localhost`, để cả agent lẫn máy chạy quickstart cùng truy cập được.

**API key:** DefectDojo → menu người dùng (góc phải trên) → **API v2 Key**.

Khi dùng thật, tạo một user riêng cho pipeline thay vì dùng `admin`. User này cần quyền thêm product trong product type `cisd-security`, vì lần import đầu sẽ tự tạo product. Hãy kiểm tra vai trò tối thiểu trong phiên bản DefectDojo của bạn.

## 2. Cấu hình cisd-security

`apps/registry.yaml`:

```yaml
defectdojo:
  enabled: true
  url: http://192.168.1.50:8080        # địa chỉ mà AGENT truy cập được
  variable_group: cisd-defectdojo       # chứa secret DEFECTDOJO_API_KEY
  product_type: cisd-security
  # minimum_severity: Info
  # verify_tls: false                   # chỉ cho bản test dùng chứng chỉ tự ký
```

Sau đó chạy `python tasks.py generate`. Generator sinh `modules/generated/defectdojo-variables.yml` để gắn variable group vào mọi job bảo mật. Phần này nằm trong template nên **cần phát hành envelope** (dời hoặc tạo tag). URL và các tuỳ chọn khác được đọc lúc chạy từ `main`.

URL **chỉ** lấy từ registry, không lấy từ biến pipeline. Nhờ vậy pipeline của app không thể đổi URL để gửi API key sang máy chủ khác.

## 3. Azure DevOps

Trong **mỗi project** có pipeline (project của cisd-security và các project app):

1. Pipelines → **Library → + Variable group**, tên `cisd-defectdojo`, biến `DEFECTDOJO_API_KEY` = API key, bấm **khoá** (secret).
2. **Pipeline permissions** của group: cho phép các pipeline app và `sec-*` (hoặc bấm *Permit* ở lần chạy đầu).
3. Nên gắn **Required template check** lên variable group: chỉ pipeline extends envelope mới dùng được key ([required-template-check.md](required-template-check.md)).

Script quickstart làm cả ba bước trên (trừ check) khi file config có khối `defectdojo`.

**Giới hạn cần biết:** một pipeline đã được phép dùng variable group thì mọi stage của nó, kể cả stage do team app viết, đều có thể tham chiếu group đó. Vì vậy hãy dùng user DefectDojo có ít quyền nhất có thể, và đổi key định kỳ.

## 4. Thử nghiệm

1. Chạy pipeline app trên `main` (hoặc `sec-<app>-full`). Trong log stage *Security - source* có step **Send findings to DefectDojo**, dạng:
   ```
   [defectdojo] app-01/main/semgrep: sent (Semgrep JSON Report, complete - closes fixed findings), test 12
   [defectdojo] http://192.168.1.50:8080/product/3
   ```
2. DefectDojo → **Products → app-01 → Findings**.
3. PR thử `test/security-gate` **không** xuất hiện trong DefectDojo. Đó là chủ đích.

| Thông báo | Nguyên nhân |
|---|---|
| `secret DEFECTDOJO_API_KEY is not available` | Thiếu variable group trong project này, sai tên biến, hoặc pipeline chưa được phép dùng group |
| `cannot reach DefectDojo at ...` | Agent không truy cập được URL (firewall, dùng `localhost`, DefectDojo chưa chạy) |
| `DefectDojo answered HTTP 403` | User của API key không đủ quyền tạo product hoặc engagement |
| `HTTP 400` kèm thông báo về scan type | Phiên bản DefectDojo không có parser đó. Đổi `TOOL_DEFECTDOJO_SCAN_TYPE` của tool |
| `disabled in apps/registry.yaml` | `defectdojo.enabled: false` trên `main` |
