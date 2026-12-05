# Hướng dẫn cho team ứng dụng

Pipeline của bạn vẫn là của bạn: bạn tự viết build, test, deploy, tự chọn agent, có build image hay không cũng được. Điều kiện duy nhất là file `azure-pipelines.yml` phải **extends envelope** của Security team. Envelope tự thêm các stage bảo mật vào trước và sau phần của bạn.

```
security_source ──► buildStages (của bạn) ──► security_image ──► deployStages (của bạn)
```

- `security_source` luôn chạy đầu tiên: scan secret, SAST, dependency trên commit của run này rồi gate.
- Stage build của bạn chỉ chạy khi `security_source` pass, **dù bạn đặt `condition` gì**.
- `security_image` scan image bạn publish (nếu có), sinh SBOM rồi gate.
- Stage deploy chỉ chạy khi cả hai stage bảo mật pass.

## 1. Bắt đầu

Security team gửi bạn file starter `apps/<app>/app-pipeline.yml` (sinh từ registry). Copy nó vào **root** repo của bạn với tên `azure-pipelines.yml`, rồi thay phần ví dụ. Mẫu đầy đủ: [examples/dev-01-pipeline/azure-pipelines.yml](../examples/dev-01-pipeline/azure-pipelines.yml).

```yaml
trigger:
  branches:
    include: [main, dev]

resources:
  repositories:
    - repository: security            # GIỮ NGUYÊN alias này
      type: git
      name: <project-security>/cisd-security
      ref: refs/tags/v2               # release do Security team công bố

extends:
  template: templates/envelope.yml@security
  parameters:
    appName: dev-01                   # tên của bạn trong registry của Security team

    buildStages:
      - stage: build
        jobs:
          - job: build
            steps:
              - script: make build test

    deployStages:
      - stage: deploy_dev
        dependsOn: []                 # (stage bảo mật luôn được thêm tự động)
        jobs:
          - deployment: deploy
            environment: dev-01-dev
            strategy:
              runOnce:
                deploy:
                  steps:
                    - script: ./deploy.sh
```

Phần **không được đổi**: `extends.template`, alias `security` và repo nó trỏ tới, `appName`. Mọi thay đổi file này cần Security team duyệt (branch policy), và compliance audit hằng ngày sẽ báo nếu có sai lệch.

## 2. Nếu bạn build container image

Ở cuối job build image, thêm module `save-image` rồi khai báo `imageArtifact`:

```yaml
    buildStages:
      - stage: build
        jobs:
          - job: image
            steps:
              - script: docker build -t dev-01:$(Build.BuildId) .
              - template: /modules/steps/save-image.yml@security
                parameters:
                  imageRef: dev-01:$(Build.BuildId)
                  # artifactName: image          (mặc định)

    imageArtifact: image
```

**Dấu `/` ở đầu đường dẫn là bắt buộc.** Stage của bạn được expand bên trong `templates/envelope.yml`, nên đường dẫn tương đối sẽ bị tính từ thư mục `templates/` (lỗi *File /templates/modules/steps/save-image.yml not found*). Quy tắc này áp dụng cho mọi template của cisd-security mà bạn dùng bên trong `buildStages` / `deployStages`.

`save-image` chạy `docker save` thành `image.tar` kèm `image-metadata.json` (commit, sha256) và publish thành pipeline artifact. Stage `security_image` tải artifact đó về, kiểm tra sha256, scan bằng Trivy, sinh SBOM, rồi gate. Không cần registry.

Khi deploy, **dùng lại chính file đã được scan**:

```yaml
                  steps:
                    - download: current
                      artifact: image
                    - script: |
                        docker load --input "$(Pipeline.Workspace)/image/image.tar"
                        docker tag dev-01:$(Build.BuildId) myregistry.azurecr.io/dev-01:$(Build.BuildId)
                        docker push myregistry.azurecr.io/dev-01:$(Build.BuildId)
```

Nếu Security team đặt `image.required: true` cho app của bạn mà pipeline không publish image, stage `security_image` sẽ fail.

## 3. Quy tắc cho stage của bạn

| Quy tắc | Vì sao | Nếu vi phạm |
|---|---|---|
| Không đặt tên stage `security_source` / `security_image` | Tên dành riêng | Run không bắt đầu, lỗi `errors/stage-names-...-are-reserved.yml: File not found` |
| Job `deployment:` phải nằm trong `deployStages` | Deploy phải chờ scan image | Run không bắt đầu, lỗi `errors/deployment-jobs-must-be-in-deployStages-not-buildStages.yml` |
| Template của cisd-security dùng bên trong stage phải có đường dẫn tuyệt đối: `/modules/...@security` | Stage được expand trong `templates/envelope.yml` | `File /templates/modules/... not found` |
| `dependsOn` phải là **danh sách** (`dependsOn: [build]`) | Envelope ghép thêm `security_source` vào danh sách | Lỗi compile |
| Stage không có `dependsOn` chỉ phụ thuộc vào stage bảo mật | Không còn mặc định "phụ thuộc stage ngay trước" | Các stage chạy song song. Muốn chạy nối tiếp thì ghi `dependsOn` rõ ràng |

`condition` của bạn vẫn hoạt động, nhưng luôn được bọc thêm điều kiện stage bảo mật phải `succeeded`. Ví dụ `condition: always()` trên stage build vẫn **không** chạy nếu `security_source` fail.

## 4. Khi gate fail

1. Mở run → stage **Security - source** (hoặc **Security - image**) → tab **Summary** (hoặc **Extensions**) có bảng *Security gate*: tool nào, lỗi gì, ở file/dòng nào.
2. Lỗi cũng hiện thành annotation trên file trong tab **Code**/PR (nếu là PR).
3. Artifact `security-reports-security_source-<n>` có report gốc, `gate-result.json` (fingerprint), `metrics.json` và SBOM.
4. Sửa lỗi rồi push lại.

Nếu là false positive hoặc rủi ro được chấp nhận: gửi Security team **fingerprint** (với secret) hoặc **rule id + path** (với SAST), lý do và hạn mong muốn. Họ thêm exception có hạn (tối đa 90 ngày) vào `policies/exceptions/<app>.yaml`. File ignore trong repo của bạn (`.gitleaksignore`, `.semgrepignore`, `.trivyignore`, …) và comment `nosemgrep` / `gitleaks:allow` **không có tác dụng**.

Cần gấp vì scanner có vấn đề (false positive hàng loạt sau khi nâng version, image của scanner hỏng)? Security team có **kill switch** có hạn. Xem [security-gates.md](security-gates.md#kill-switch).

## 5. Những thứ bạn không cần (và không thể) cấu hình

- Tool nào chạy, ruleset Semgrep, ngưỡng fail/warn, chế độ audit/enforce: do Security team đặt trong registry và policy, áp dụng từ run tiếp theo mà không cần sửa repo của bạn.
- Agent của job bảo mật: luôn là `ubuntu-latest` do envelope chọn (để kết quả scan không phụ thuộc agent của team).
- Biến pipeline của bạn không ảnh hưởng tới job bảo mật: các biến quan trọng được đặt ở mức job (ghi đè biến cấp pipeline), còn settings của scanner được nạp lại từ registry ngay trước khi scan.

## 6. Merge vẫn có PR gate riêng

Ngoài pipeline của bạn, PR vào default branch còn chạy `sec-<app>-pr` (Build Validation, Required) do Security team sở hữu. Nó dùng cùng module scan, nhưng YAML nằm trong repo của Security nên không phụ thuộc vào file pipeline của bạn. Bạn sẽ thấy nó trong danh sách policy của PR với tên *Security gate*.

Nếu muốn, bạn có thể đặt pipeline của mình làm Build Validation thứ hai cho PR. Envelope tự nhận biết run do PR kích hoạt và scan merge commit của PR.
