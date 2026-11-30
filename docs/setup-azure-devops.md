# Cấu hình Azure DevOps từng bước

Giả định: cùng một Azure DevOps organization. dev-01 và sec-01 có thể nằm cùng project hoặc khác project.

## 1. Đưa sec-01 lên Azure Repos

```bash
git remote add origin https://dev.azure.com/<org>/<project>/_git/sec-01
git push -u origin main
```

Default branch của sec-01 **phải là `main`**. Khi một pipeline được trigger bởi repo khác (dev-01), Azure DevOps luôn đọc YAML từ **default branch** của sec-01. Vì vậy thay đổi trên feature branch của sec-01 sẽ không có hiệu lực cho đến khi được merge.

## 2. Sửa tên repo ứng dụng

Trong cả 3 file `pipelines/security-pr.yml`, `security-ci.yml` và `security-full.yml`:

```yaml
resources:
  repositories:
    - repository: app            # giữ nguyên alias "app"
      type: git
      name: MyProject/dev-01     # <Project>/<Repo>
```

Giá trị `name` phải là chuỗi cố định, không dùng được biến ở đây.

## 3. Tạo pipeline

Vào **Pipelines → New pipeline → Azure Repos Git → sec-01 → Existing Azure Pipelines YAML file**, rồi tạo lần lượt:

| Tên pipeline (gợi ý) | File |
|---|---|
| `sec-01-security-pr` | `/pipelines/security-pr.yml` |
| `sec-01-security-ci` | `/pipelines/security-ci.yml` |
| `sec-01-security-full` | `/pipelines/security-full.yml` |
| `sec-01-selftest` | `/pipelines/selftest.yml` |

Với mỗi pipeline, chọn **Save** (không chọn Run).

## 4. Quyền truy cập dev-01

1. **Build service có quyền đọc dev-01:** vào **Project settings → Repositories → dev-01 → Security**. Với identity `<Project> Build Service (<org>)`, đặt **Read = Allow**.
   - Nếu dev-01 nằm ở project khác: vào **Project settings → Pipelines → Settings** và tắt **Limit job authorization scope to current project for non-release pipelines**. Một cách khác là cấp quyền Read cho `Project Collection Build Service (<org>)`.
2. **Cấp quyền cho pipeline dùng repository resource:** lần chạy đầu tiên của mỗi pipeline sẽ dừng ở trạng thái *"This pipeline needs permission to access a resource"*. Bấm **View → Permit**.
   - Nên chạy tay `sec-01-security-ci` một lần để làm bước này.
   - Riêng `sec-01-security-pr` sẽ báo lỗi khi chạy tay vì không phải PR. Hãy permit nó từ lần chạy đầu tiên do PR kích hoạt, hoặc vào **Project settings → Repositories → dev-01 → Security → Pipeline permissions** và thêm pipeline vào đó.
3. **Không cần tắt** setting *Protect access to repositories in YAML pipelines*. Pipeline khai báo dev-01 trong `resources` và dùng `checkout`, nên bước permit ở trên là đủ.

## 5. Branch policy trên dev-01/main (cơ chế chặn merge)

Vào **Repos → Branches → `main` (của dev-01) → … → Branch policies**:

- **Build Validation → +**
  - Build pipeline: `sec-01-security-pr`
  - Trigger: **Automatic**
  - Policy requirement: **Required**
  - Build expiration: **Immediately when main is updated**
  - Display name: `Security gate`
- Nên bật thêm:
  - **Require a minimum number of reviewers**
  - **Check for linked work items** (tuỳ quy trình)
  - **Limit merge types** (ví dụ chỉ cho phép squash hoặc merge commit)

Khi đã có branch policy, không ai push trực tiếp vào `main` được nữa: mọi thay đổi phải đi qua PR và qua security gate. Push lên `dev` vẫn được scan bởi `security-ci`, nhưng đó là phát hiện (pipeline đỏ), không phải ngăn chặn.

Có thể thêm Build Validation tương tự trên nhánh `dev` nếu muốn chặn cả PR vào `dev`.

## 6. Bảo vệ chính sec-01

Nếu developer sửa được sec-01 thì security gate không còn ý nghĩa. Cần cấu hình:

1. **Branch policy trên sec-01/main:**
   - Require reviewers, trong đó **Automatically included reviewers** là nhóm *Security Team* (Required), áp dụng cho path `/policies/*`, `/templates/*`, `/scripts/*`, `/configs/*`, `/pipelines/*`.
   - Build Validation `sec-01-selftest` (Required). Bước này chặn merge policy sai cú pháp, exception thiếu người duyệt hoặc dài quá 90 ngày, và script bị lỗi.
2. **Quyền repo sec-01:** nhóm Contributors của dev chỉ có **Read**. Chỉ Security Team có Contribute.
3. **Quyền pipeline:** trong **Pipelines → … → Manage security** của 3 pipeline security, bỏ quyền *Edit pipeline* và *Delete pipeline* của dev. Mục đích là để dev không đổi được file YAML mà pipeline trỏ tới hay đổi trigger trong UI.
4. Nếu dùng nhiều nhánh cho sec-01, tạo thêm policy cho mọi nhánh (`*`) để không ai sửa YAML trên nhánh khác rồi trỏ pipeline sang nhánh đó.

## 7. Kiểm thử end-to-end

Dùng code trong `examples/dev-01-smoke/` (xem README trong thư mục đó):

1. Tạo nhánh từ `dev` trên dev-01, copy file mẫu vào, rồi push. `sec-01-security-ci` phải chạy và chuyển sang màu đỏ.
2. Tạo PR vào `main`. Policy *Security gate* phải chạy, fail, và nút **Complete** bị khoá.
3. Mở run và kiểm tra:
   - Tab **Extensions** (hoặc *Summary*) có bảng *Security gate*.
   - Artifact `security-reports-1` chứa `gate-result.json` (có fingerprint để xin exception).
   - Nếu đã cài extension **SARIF SAST Scans Tab** thì có thêm tab **Scans**.
4. Xoá các lỗi, push lại. Gate pass và PR có thể complete.

## 8. Agent

- Mặc định dùng Microsoft-hosted `ubuntu-latest`, vì agent này có sẵn Docker, git và Python.
- Nếu dùng self-hosted agent: agent cần Docker, git ≥ 2.30, Python 3.12 trong tool cache (cho task `UsePythonVersion`), và cần truy cập được `ghcr.io`, Docker Hub, `semgrep.dev` (registry rules) cùng mirror DB của Trivy.
- Truyền pool qua tham số `pool` của template:

```yaml
extends:
  template: ../templates/security-scan.yml
  parameters:
    mode: pr
    pool:
      name: MySelfHostedPool
```

## 9. Thêm repo ứng dụng khác (dev-02, …)

Mỗi repo cần một bộ `security-pr` / `security-ci` riêng, ví dụ `pipelines/dev-02/security-pr.yml` với `name: MyProject/dev-02`. Tất cả dùng chung `templates/` và `policies/`. Script `prepare-target.sh` sẽ fail nếu Build Validation của repo A trỏ nhầm vào pipeline của repo B. Exception có thể giới hạn theo repo bằng trường `repos: [dev-02]`.
