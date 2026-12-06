# Required template check

Compliance audit phát hiện pipeline không dùng envelope, nhưng chỉ sau khi chuyện đã xảy ra. Required template check thì chặn từ trước.

Cách hoạt động: bạn gắn check lên một resource cần bảo vệ, ví dụ environment dùng để deploy. Từ đó, mỗi khi một job muốn dùng resource này, Azure DevOps kiểm tra pipeline của job đó. Nếu pipeline không `extends` đúng template, ở đúng repo và đúng phiên bản, job bị dừng.

Resource có thể gắn check gồm: environment, service connection, agent pool, variable group, secure file và repository. Với mô hình này, nên gắn check lên:

- Environment dùng để deploy, ví dụ `dev-01-prod`, `dev-01-dev`.
- Service connection dùng để deploy hoặc push image, ví dụ kết nối tới Azure Resource Manager, Kubernetes hoặc container registry.

Check cần ba thông tin: repo `<project security>/cicd-security`, ref `refs/tags/v2`, và đường dẫn `templates/envelope.yml`.

## Giới hạn cần biết

- Check chỉ có tác dụng khi pipeline dùng resource được bảo vệ. Một pipeline không deploy gì sẽ không bị check này chặn. Pipeline đó vẫn bị PR gate và compliance audit kiểm tra.
- Check chỉ kiểm tra template mà pipeline `extends`, không kiểm tra stage nào dùng resource. Envelope đã tự chặn job `deployment` nằm trong `buildStages`. Nhưng một job thường trong `buildStages` vẫn có thể dùng service connection, ví dụ để push image trước khi image được scan. Trường hợp này chỉ compliance audit phát hiện được. Vì vậy nên gắn check lên environment, và dùng job `deployment` cho mọi bước deploy.
- Khi phát hành envelope mới (`refs/tags/v3`), check phải chấp nhận cả phiên bản mới. Trong thời gian chuyển đổi, thêm một required template thứ hai cho `v3`. Khi mọi app đã chuyển, xoá `v2` (xem [releasing.md](releasing.md)).

## Cách 1: dùng giao diện

Vào **Pipelines → Environments → `<environment>` → Approvals and checks → + → Required template → +**, rồi điền:

| Trường | Giá trị |
|---|---|
| Repository type | Azure Repos |
| Repository | `<project security>/cicd-security` |
| Ref | `refs/tags/v2` |
| Path to required template | `templates/envelope.yml` |

Với service connection, vào **Project settings → Service connections → `<connection>` → … → Approvals and checks** và làm tương tự.

## Cách 2: dùng script

```bash
# xem trước: tìm resource và in nội dung check sẽ tạo
AZURE_DEVOPS_EXT_PAT=... python scripts/configure_checks.py --org https://dev.azure.com/<org> \
    --project dev-01 --environment dev-01-prod --environment dev-01-dev --service-connection azure-prod

# thực hiện
... --apply --check-type-id <id>
```

Script lấy repo, ref và đường dẫn từ khối `security` trong `apps/registry.yaml`. Muốn dùng ref khác, thêm `--ref`. Resource nào đã có đúng check này thì script bỏ qua.

Về `--check-type-id`: Microsoft không công bố mã của loại check *Required template* trong tài liệu REST API. Vì vậy bạn cần tạo check này một lần bằng giao diện, rồi đọc mã bằng lệnh sau:

```
GET https://dev.azure.com/<org>/<project>/_apis/pipelines/checks/configurations?resourceType=environment&resourceId=<environment id>&$expand=settings&api-version=7.1-preview.1
```

Trong kết quả, tìm check có `type.name` là `ExtendsCheck`. Giá trị `type.id` của nó là mã cần dùng. Script không tự đoán mã này.

> API này đang ở dạng preview, và script **chưa chạy với organization thật**. Hãy chạy xem trước. Sau khi chạy `--apply`, mở giao diện để chắc check hiển thị đúng repo, ref và đường dẫn.

## Cách 3: dùng Terraform

Provider `microsoft/azuredevops` có resource `azuredevops_check_required_template`:

```hcl
resource "azuredevops_check_required_template" "envelope_prod" {
  project_id           = data.azuredevops_project.app.id
  target_resource_id   = azuredevops_environment.prod.id
  target_resource_type = "environment"      # hoặc "endpoint" cho service connection

  required_template {
    repository_type = "azuregit"
    repository_name = "<project security>/cicd-security"
    repository_ref  = "refs/tags/v2"
    template_path   = "templates/envelope.yml"
  }
}
```

Tên các thuộc tính có thể khác giữa các phiên bản provider. Hãy kiểm tra với phiên bản bạn dùng trước khi apply.

## Kiểm tra lại

1. Tạo một pipeline thử không dùng envelope, cho nó deploy vào environment đã gắn check. Kết quả đúng: stage deploy dừng với thông báo *Checks failed: Required template*.
2. Chạy pipeline của app, dùng envelope `refs/tags/v2`. Kết quả đúng: check pass.
3. Đổi `ref` trong pipeline của app sang `refs/heads/main`. Kết quả đúng: check fail, và compliance audit cũng báo lỗi.
