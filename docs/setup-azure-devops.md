# Cấu hình Azure DevOps từng bước

Giả định: một Azure DevOps organization. cisd-security và các app có thể nằm cùng project hoặc khác project (mục 10).

Thứ tự: đưa repo lên (1) → khai báo app (2) → bảo vệ cisd-security (6) → onboard từng app (3–5) → pipeline của app (7) → Required template check (8) → compliance audit (9) → kiểm thử (11).

## 1. Đưa cisd-security lên Azure Repos

```bash
git remote add origin https://dev.azure.com/<org>/<project>/_git/cisd-security
git push -u origin main
git tag v2 && git push origin v2          # release đầu tiên của envelope (docs/releasing.md)
```

- Default branch **phải là `main`**. Pipeline do security sở hữu và cấu hình (registry, policy, switch) luôn được đọc từ `main`.
- Pipeline của app pin envelope theo tag (`refs/tags/v2`).

## 2. Khai báo app trong registry

Sửa `apps/registry.yaml`: `security.project` (project chứa cisd-security), `defaults.project`, danh sách `apps` (mỗi app `pipeline: envelope` hoặc `managed`, `image.required`). Rồi:

```bash
python tasks.py generate   # apps/<app>/security-*.yml, apps/<app>/app-pipeline.yml, modules/generated/
python tasks.py check
```

Commit cả file được sinh ra. Không sửa tay file trong `apps/<app>/` và `modules/generated/`.

## 3. Tạo pipeline do security sở hữu + branch policy

**Cách 1 — script** (cần `az` CLI + extension `azure-devops`):

```bash
python scripts/onboard_azure.py --org https://dev.azure.com/<org> --app dev-01 \
    --pipeline-reviewers security-team@<company>              # xem trước
python scripts/onboard_azure.py ... --apply                     # thực thi
```

Script tạo `sec-<app>-pr` (+ Build Validation), `sec-<app>-full`, `sec-<app>-ci` (chỉ app `managed`), và required reviewer trên `/azure-pipelines.yml` (app `envelope`). Cuối output là danh sách việc còn phải làm tay.

**Cách 2 — thủ công:** **Pipelines → New pipeline → Azure Repos Git → cisd-security → Existing Azure Pipelines YAML file**, đặt trong folder `\security\<app>`, chọn **Save** (không Run):

| Pipeline | File | Project | Khi nào |
|---|---|---|---|
| `sec-<app>-pr` | `/apps/<app>/security-pr.yml` | **project của app** | mọi app |
| `sec-<app>-full` | `/apps/<app>/security-full.yml` | project của cisd-security | mọi app |
| `sec-<app>-ci` | `/apps/<app>/security-ci.yml` | project của cisd-security | `pipeline: managed` |

Một lần duy nhất (project của cisd-security): `cisd-security-selftest` (`/pipelines/selftest.yml`), `cisd-security-compliance` (`/pipelines/compliance-audit.yml`), và nếu cần `cisd-security-generate` (`/pipelines/generate.yml`, xem [windows.md](windows.md)).

## 4. Quyền

| Identity | Quyền | Để làm gì |
|---|---|---|
| `<project app> Build Service (<org>)` | **Read** trên repo `cisd-security` | Pipeline của app tải envelope + module; job bảo mật fetch cấu hình từ `main`; `sec-<app>-pr` đọc YAML |
| `<project app> Build Service (<org>)` | **Read** trên repo app | Checkout (thường đã có sẵn) |
| `<project security> Build Service (<org>)` | **Read** trên repo app | `sec-<app>-full` / `-ci` checkout code app |
| `<project security> Build Service (<org>)` | Read code, View builds, View build pipeline (+ có thể Queue builds) trên các project được audit | Compliance audit ([compliance.md](compliance.md)) |

- Giữ **Limit job authorization scope** ở trạng thái **bật**; cấp quyền tường minh như bảng trên.
- **Cross-project:** quyền Read trên repo là **chưa đủ**. Identity còn cần *View project-level information* trên project chứa repo, nếu không git báo `TF401019 ... does not exist or you do not have permissions`. Cách đơn giản: thêm `<project pipeline> Build Service (<org>)` vào nhóm **Readers** của project kia. Cách hẹp hơn (như `quickstart_azure.py` làm): chỉ cấp *View project-level information* + Read trên đúng repo đó.
- Nếu *Limit job authorization scope* bị **tắt**, job chạy bằng `Project Collection Build Service (<org>)`: cấp quyền cho identity đó thay vì build service của project.
- **Permit:** lần chạy đầu tiên, mỗi pipeline dừng ở *"This pipeline needs permission to access a resource"*. Bấm **View → Permit** (repo app cho pipeline security; repo `cisd-security` cho pipeline của app). Với `sec-<app>-pr`, permit từ lần chạy đầu tiên do PR kích hoạt, hoặc thêm pipeline vào **Project settings → Repositories → <repo> → Security → Pipeline permissions**.
- Giữ bật *Protect access to repositories in YAML pipelines*.

## 5. Branch policy trên default branch của app

Script ở mục 3 tạo hai policy. Làm tay: **Repos → Branches → `main` → Branch policies**:

- **Build Validation → +**: pipeline `sec-<app>-pr`, Trigger **Automatic**, **Required**, Build expiration **Immediately when main is updated**, display name `Security gate`.
- **Automatically included reviewers → +** (app `envelope`): nhóm Security, **Required**, *Path filter* `/azure-pipelines.yml`, message "Pipeline changes need Security team approval".
- Nên bật thêm: minimum reviewers, limit merge types.

Không ai push thẳng vào `main` được nữa; mọi thay đổi qua PR và qua *Security gate*.

## 6. Bảo vệ chính cisd-security

Nếu người khác sửa được cisd-security thì mọi lớp trên vô nghĩa.

1. **Branch policy trên `main`:**
   - **Minimum number of reviewers: 2**, không cho người push tự duyệt, reset vote khi có push mới.
   - Automatically included reviewers: nhóm *Security Team* (Required) cho toàn repo.
   - Build Validation `cisd-security-selftest` (Required): chặn registry/policy sai, exception > 90 ngày, switch > 30 ngày, tool thiếu policy, file generated lệch, template tham chiếu file không tồn tại, test fail.
2. **Quyền repo:** dev chỉ có **Read**. Chỉ Security team có Contribute, **Create tag** và **Force push** (dời tag, xem [releasing.md](releasing.md)).
3. **Quyền pipeline:** trên folder `\security` (ở **mọi** project có pipeline security), *Edit build pipeline*, *Delete build pipeline*, *Administer build permissions* = **Deny** cho nhóm không phải Security. Người sửa được pipeline có thể đổi đường dẫn YAML sang repo của họ.
4. Áp policy cho mọi nhánh (`*`) nếu dùng nhiều nhánh, để không ai trỏ pipeline sang nhánh chưa được duyệt.

## 7. Pipeline của app (envelope)

1. Gửi team file `apps/<app>/app-pipeline.yml`. Team đặt nó thành `azure-pipelines.yml` ở root repo, thay phần build/deploy ([for-app-teams.md](for-app-teams.md)).
2. Tạo pipeline từ file đó trong project của app (team làm, hoặc lệnh `az pipelines create` mà `onboard_azure.py` in ra).
3. Lần chạy đầu: **Permit** repo `cisd-security`.
4. App `pipeline: managed` (chưa có pipeline riêng) dùng `sec-<app>-ci` thay thế. Khi team có pipeline: đổi sang `envelope`, generate, onboard lại, xoá `sec-<app>-ci`.

## 8. Required template check

Gắn lên environment / service connection dùng để deploy: [required-template-check.md](required-template-check.md).

## 9. Compliance audit

Tạo pipeline `cisd-security-compliance`, cấp quyền (mục 4), sửa `policies/compliance.yaml` (danh sách project, repo bỏ qua): [compliance.md](compliance.md).

## 10. App repo nằm ở project khác với cisd-security

Ví dụ: cisd-security ở project `Security`, `dev-02` ở project `Shop`.

| Pipeline | Project | Lý do |
|---|---|---|
| pipeline của app (`azure-pipelines.yml`) | **Shop** | Của team app |
| `sec-dev-02-pr` | **Shop** | Build Validation chỉ chọn được pipeline cùng project với repo. YAML vẫn đọc từ `Security/cisd-security` |
| `sec-dev-02-full` (`-ci`) | **Security** | Lịch / resource trigger hoạt động giữa các project trong cùng organization |

```
Project Security                                   Project Shop
┌──────────────────────────────────┐               ┌──────────────────────────────────────────┐
│ repo cisd-security               │◄── envelope ──│ repo dev-02                              │
│   templates, modules (tag v2)    │    + config   │   azure-pipelines.yml (extends envelope) │
│   registry, policies (main)      │◄── YAML ──────│ pipeline \security\dev-02\sec-dev-02-pr  │
│ pipelines \security\dev-02\      │               │ main: Build Validation ──► -pr           │
│   sec-dev-02-full ── checkout ───┼──────────────►│       Required reviewer on the YAML file │
└──────────────────────────────────┘               └──────────────────────────────────────────┘
```

Cấu hình:
1. Registry: `project: Shop` cho app. Resource `security` trong starter đã ghi `Security/cisd-security`.
2. `onboard_azure.py` tự đặt từng pipeline vào đúng project; thủ công thì với `-pr`: project `Shop` → New pipeline → Azure Repos Git → chọn project `Security` → `cisd-security` → `/apps/dev-02/security-pr.yml`.
3. Quyền đọc chéo **hai chiều**: `Security Build Service` đọc `Shop/dev-02`; `Shop Build Service` đọc `Security/cisd-security` (và `Shop/dev-02`).
4. Branch policy trên `Shop/dev-02` cần quyền Project Administrator của `Shop`.
5. Khoá *Edit build pipeline* trên folder `\security` của project `Shop`.

Project Administrator của `Shop` luôn xoá được branch policy. Cơ chế này bảo vệ trước developer, không trước admin của project đó; compliance audit sẽ báo khi policy biến mất. Hãy giới hạn số admin và theo dõi Auditing log.

`resolve_app.py` và `prepare-target.sh` so sánh cả **project lẫn tên repo**, nên `Security/dev-01` và `Shop/dev-01` không bị nhầm.

## 11. Kiểm thử end-to-end

1. **PR gate:** dùng `examples/dev-01-smoke/` (README trong đó). Tạo PR vào `main` → *Security gate* fail, nút **Complete** bị khoá.
2. **Envelope:** push code smoke lên nhánh có trigger → stage **Security - source** fail, stage build **không chạy** (kể cả khi đặt `condition: always()`).
3. **Image:** với `examples/dev-01-pipeline/azure-pipelines.yml` và `Dockerfile` của smoke test → **Security - image** fail vì base image cũ, stage deploy không chạy.
4. **Envelope rules:** thêm job `deployment` vào `buildStages` → run không bắt đầu được (`errors/...yml: File not found`).
5. **Identity:** đổi `appName` thành app khác → `resolve` fail.
6. **Required template check:** pipeline không extends envelope deploy vào environment được bảo vệ → bị chặn.
7. **Compliance audit:** đổi `ref` sang `refs/heads/main` trên một nhánh thử rồi chạy audit với `--app` → báo `pipeline-file`.
8. **Kill switch:** thêm switch `audit` cho app smoke (hạn 1 ngày), merge → chạy lại → gate pass với mục *Kill switches in effect*. Xoá switch.

## 12. Agent

- Job bảo mật trong envelope luôn chạy trên Microsoft-hosted `ubuntu-latest` (team app không đổi được). Muốn dùng self-hosted pool: sửa `pool` trong `templates/envelope.yml` (phát hành bản mới).
- Pipeline do security sở hữu: `pool` theo registry (`defaults.pool` hoặc của từng app).
- Self-hosted cần Docker, git ≥ 2.30, Python 3.12 trong tool cache, và truy cập `ghcr.io`, Docker Hub, `semgrep.dev`, PyPI, DB mirror của Trivy.
