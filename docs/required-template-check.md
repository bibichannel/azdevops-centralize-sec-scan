# Required template check

Compliance audit **phát hiện** pipeline không dùng envelope, nhưng chỉ sau khi chuyện đã xảy ra. Required template check **ngăn** từ trước: một job dùng resource được bảo vệ (environment, service connection, agent pool, variable group, secure file, repository) sẽ bị dừng nếu pipeline không `extends` đúng template ở đúng repo và ref.

Với mô hình này, gắn check lên:

- **Environment** dùng để deploy (`dev-01-prod`, `dev-01-dev`, …)
- **Service connection** dùng để deploy hoặc push image (Azure Resource Manager, Kubernetes, container registry)

Check yêu cầu: repository `<project security>/cisd-security`, ref `refs/tags/v2`, path `templates/envelope.yml`.

## Giới hạn cần biết

- Check chỉ có tác dụng khi pipeline **dùng** resource được bảo vệ. Một pipeline không deploy gì sẽ không bị check chặn (nhưng vẫn bị PR gate và compliance audit).
- Check chỉ kiểm tra template được `extends`, không kiểm tra stage nào dùng resource. Envelope tự chặn job `deployment` trong `buildStages`; một job thường dùng service connection trong `buildStages` (ví dụ push image trước khi scan) thì chỉ compliance audit phát hiện được. Đó là lý do nên gắn check lên **environment** và dùng `deployment` job cho mọi bước deploy.
- Khi phát hành envelope mới (`refs/tags/v3`), check phải chấp nhận cả ref mới. Thêm required template thứ hai cho v3 trong thời gian chuyển đổi, rồi bỏ v2 (xem [releasing.md](releasing.md)).

## Cách 1: UI

**Pipelines → Environments → `<environment>` → Approvals and checks → + → Required template → +**:

| Trường | Giá trị |
|---|---|
| Repository type | Azure Repos |
| Repository | `<project security>/cisd-security` |
| Ref | `refs/tags/v2` |
| Path to required template | `templates/envelope.yml` |

Service connection: **Project settings → Service connections → `<connection>` → … → Approvals and checks**, làm tương tự.

## Cách 2: script

```bash
# xem trước: tìm resource và in nội dung check sẽ tạo
AZURE_DEVOPS_EXT_PAT=... python scripts/configure_checks.py --org https://dev.azure.com/<org> \
    --project dev-01 --environment dev-01-prod --environment dev-01-dev --service-connection azure-prod

# áp dụng
... --apply --check-type-id <id>
```

Repo, ref và path được lấy từ `security` trong `apps/registry.yaml` (đổi ref bằng `--ref`). Script bỏ qua resource đã có đúng check đó.

**`--check-type-id`:** Microsoft không công bố id của loại check *Required template* trong tài liệu REST. Hãy tạo check này một lần bằng UI, rồi đọc id:

```
GET https://dev.azure.com/<org>/<project>/_apis/pipelines/checks/configurations?resourceType=environment&resourceId=<environment id>&$expand=settings&api-version=7.1-preview.1
```

Trong kết quả, `value[].type.id` của check có `type.name` = `ExtendsCheck` chính là id cần dùng. Script không tự đoán id này.

> API check configurations là **preview API**, và script **chưa chạy với organization thật**. Chạy preview trước, sau khi `--apply` hãy mở UI để xác nhận check hiển thị đúng repo/ref/path.

## Cách 3: Terraform

Provider `microsoft/azuredevops` có resource `azuredevops_check_required_template`:

```hcl
resource "azuredevops_check_required_template" "envelope_prod" {
  project_id           = data.azuredevops_project.app.id
  target_resource_id   = azuredevops_environment.prod.id
  target_resource_type = "environment"      # hoặc "endpoint" cho service connection

  required_template {
    repository_type = "azuregit"
    repository_name = "<project security>/cisd-security"
    repository_ref  = "refs/tags/v2"
    template_path   = "templates/envelope.yml"
  }
}
```

Kiểm tra tên thuộc tính với version provider bạn dùng trước khi apply.

## Thử nghiệm

1. Tạo một pipeline thử **không** extends envelope, deploy vào environment đã gắn check → stage deploy dừng với *Checks failed: Required template*.
2. Chạy pipeline của app (extends envelope `refs/tags/v2`) → check pass.
3. Sửa thử `ref` của pipeline app sang `refs/heads/main` → check fail (và compliance audit cũng báo).
