# Hướng dẫn cho team ứng dụng

Trang này dành cho developer trong các team ứng dụng (team app). Nó giải thích bạn cần đổi gì trong pipeline, và cần làm gì khi bước kiểm tra bảo mật báo lỗi. Nếu gặp từ lạ, xem [trang thuật ngữ](glossary.md).

## Điều gì thay đổi với pipeline của bạn

Pipeline vẫn là của bạn. Bạn vẫn tự viết các bước build, test và deploy, tự chọn agent, và tự quyết định có build container image hay không.

Chỉ có một yêu cầu: file `azure-pipelines.yml` phải `extends` một template của team Security, gọi là envelope. Envelope bọc quanh pipeline của bạn và tự thêm hai bước kiểm tra bảo mật:

```
security_source ──► buildStages (của bạn) ──► security_image ──► deployStages (của bạn)
```

Thứ tự chạy như sau:

1. `security_source` luôn chạy đầu tiên. Nó scan code của commit đang chạy để tìm mật khẩu bị lộ, lỗi trong code và thư viện có lỗ hổng.
2. Các stage build của bạn chỉ chạy khi `security_source` pass. Điều này luôn đúng, kể cả khi bạn đặt `condition` khác.
3. `security_image` scan container image mà bạn build ra (nếu có).
4. Các stage deploy của bạn chỉ chạy khi cả hai bước kiểm tra đều pass.

## 1. Bắt đầu

Team Security sẽ gửi bạn một file mẫu tên `apps/<app>/app-pipeline.yml`. Bạn làm như sau:

1. Copy file đó vào thư mục gốc repo của bạn, đổi tên thành `azure-pipelines.yml`.
2. Thay phần build và deploy mẫu bằng các bước thật của bạn.

Một ví dụ đầy đủ có trong [examples/dev-01-pipeline/azure-pipelines.yml](../examples/dev-01-pipeline/azure-pipelines.yml). File trông như sau:

```yaml
trigger:
  branches:
    include: [main, dev]

resources:
  repositories:
    - repository: security            # GIỮ NGUYÊN tên này
      type: git
      name: <project-security>/cicd-security
      ref: refs/tags/v2               # phiên bản envelope do team Security công bố

extends:
  template: templates/envelope.yml@security
  parameters:
    appName: dev-01                   # tên app của bạn trong danh sách của team Security

    buildStages:
      - stage: build
        jobs:
          - job: build
            steps:
              - script: make build test

    deployStages:
      - stage: deploy_dev
        dependsOn: []                 # stage bảo mật luôn được thêm tự động
        jobs:
          - deployment: deploy
            environment: dev-01-dev
            strategy:
              runOnce:
                deploy:
                  steps:
                    - script: ./deploy.sh
```

Có ba chỗ bạn không được đổi:

- `extends.template`: dòng chỉ ra template của team Security.
- Khối `repository: security` và repo mà nó trỏ tới.
- `appName`: tên app của bạn.

Mọi thay đổi trên file này đều cần team Security duyệt trong pull request. Ngoài ra, mỗi ngày có một bước kiểm tra tự động (compliance audit). Nếu file bị sửa sai, bước này sẽ báo cho team Security.

## 2. Nếu bạn build container image

Nếu app của bạn chạy bằng container, bạn cần làm thêm hai việc trong pipeline.

Việc thứ nhất: ở cuối job build image, thêm module `save-image`. Việc thứ hai: khai báo `imageArtifact`, tức tên của file image sẽ được lưu lại.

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
                  # artifactName: image          (giá trị mặc định)

    imageArtifact: image
```

Chú ý dấu `/` ở đầu đường dẫn `/modules/steps/save-image.yml`. Bắt buộc phải có dấu này. Lý do là stage của bạn được đặt bên trong file `templates/envelope.yml`. Nếu thiếu dấu `/`, Azure sẽ tìm file trong thư mục `templates/` và báo lỗi *File /templates/modules/steps/save-image.yml not found*. Quy tắc này áp dụng cho mọi template của cicd-security mà bạn dùng bên trong `buildStages` hoặc `deployStages`.

Module `save-image` làm những việc sau:

1. Lưu image thành một file `image.tar` bằng lệnh `docker save`.
2. Ghi thêm file `image-metadata.json`, chứa commit và mã sha256 của file image. Mã sha256 giống như dấu vân tay của file. Chỉ cần file thay đổi một byte, mã này sẽ khác.
3. Publish hai file trên thành pipeline artifact, tức là file được lưu lại để các stage sau tải về.

Sau đó stage `security_image` tải artifact về, kiểm tra mã sha256, scan bằng Trivy, sinh SBOM rồi chạy gate. Bạn không cần container registry cho bước này.

Khi deploy, hãy dùng lại đúng file image đã được scan, đừng build lại:

```yaml
                  steps:
                    - download: current
                      artifact: image
                    - script: |
                        docker load --input "$(Pipeline.Workspace)/image/image.tar"
                        docker tag dev-01:$(Build.BuildId) myregistry.azurecr.io/dev-01:$(Build.BuildId)
                        docker push myregistry.azurecr.io/dev-01:$(Build.BuildId)
```

Team Security có thể đánh dấu app của bạn là bắt buộc có image (`image.required: true`). Khi đó, nếu pipeline không publish image, stage `security_image` sẽ fail.

## 3. Quy tắc cho stage của bạn

Envelope đặt một số quy tắc cho các stage bạn viết. Nếu vi phạm, pipeline sẽ không chạy hoặc chạy sai thứ tự.

| Quy tắc | Lý do | Nếu vi phạm |
|---|---|---|
| Không đặt tên stage là `security_source` hoặc `security_image` | Hai tên này dành cho stage bảo mật | Pipeline không bắt đầu, báo lỗi `errors/stage-names-...-are-reserved.yml: File not found` |
| Job deploy (`deployment:`) phải nằm trong `deployStages` | Deploy phải chờ image được scan xong | Pipeline không bắt đầu, báo lỗi `errors/deployment-jobs-must-be-in-deployStages-not-buildStages.yml` |
| Template của cicd-security dùng trong stage phải có `/` ở đầu đường dẫn, ví dụ `/modules/...@security` | Stage của bạn nằm bên trong `templates/envelope.yml` | Báo lỗi `File /templates/modules/... not found` |
| `dependsOn` phải viết dạng danh sách, ví dụ `dependsOn: [build]` | Envelope cần thêm stage bảo mật vào danh sách này | Lỗi khi dựng pipeline |
| Nếu stage cần chạy sau một stage khác, phải ghi `dependsOn` rõ ràng | Khi có envelope, stage không có `dependsOn` chỉ chờ stage bảo mật, không chờ stage đứng trước nó | Các stage chạy song song thay vì lần lượt |

`condition` của bạn vẫn hoạt động. Nhưng envelope luôn thêm một điều kiện nữa: stage bảo mật phía trước phải pass. Ví dụ, dù bạn đặt `condition: always()` cho stage build, stage đó vẫn không chạy nếu `security_source` fail.

## 4. Khi gate báo lỗi

Khi gate fail, bạn tìm nguyên nhân theo các bước sau:

1. Mở lần chạy bị lỗi, chọn stage **Security - source** (hoặc **Security - image**), rồi mở tab **Summary** (hoặc **Extensions**). Bảng *Security gate* cho biết công cụ nào báo lỗi, lỗi gì, ở file nào, dòng nào.
2. Nếu đây là pull request, lỗi cũng hiện ngay trên file trong tab **Code** của PR.
3. Nếu cần chi tiết hơn, tải artifact `security-reports-security_source-<n>`. Trong đó có report gốc của từng công cụ, file `gate-result.json` (chứa fingerprint của từng lỗi), `metrics.json` và SBOM.
4. Sửa lỗi rồi push lại.

Có trường hợp lỗi là báo sai, hoặc là rủi ro mà công ty chấp nhận. Khi đó bạn xin exception từ team Security. Gửi họ các thông tin sau:

- Với lỗi secret: fingerprint của lỗi (lấy trong `gate-result.json`).
- Với lỗi code (SAST): rule id và đường dẫn file.
- Lý do bạn cho rằng đây không phải lỗi thật, hoặc vì sao chấp nhận được.
- Bạn cần exception tới ngày nào.

Team Security sẽ thêm exception vào `policies/exceptions/<app>.yaml`. Exception có hạn tối đa 90 ngày.

Lưu ý: bạn không tự tắt lỗi được từ repo của mình. Các file ignore như `.gitleaksignore`, `.semgrepignore`, `.trivyignore` và các comment như `nosemgrep` hay `gitleaks:allow` đều bị bỏ qua.

Nếu công cụ scan gặp sự cố, ví dụ báo sai hàng loạt sau khi nâng phiên bản, team Security có thể bật kill switch để tạm nới gate. Xem [security-gates.md](security-gates.md#5-kill-switch).

## 5. Những thứ bạn không cần (và không thể) cấu hình

- Công cụ scan nào chạy, bộ luật của Semgrep, mức lỗi nào thì chặn, chế độ audit hay enforce: team Security đặt những thứ này trong registry và policy. Thay đổi có hiệu lực ngay lần chạy sau, bạn không cần sửa repo.
- Agent chạy job bảo mật: envelope luôn chọn `ubuntu-latest`. Nhờ vậy kết quả scan không phụ thuộc vào máy mà team bạn dùng.
- Biến pipeline của bạn không ảnh hưởng tới job bảo mật. Các biến quan trọng được đặt lại ở cấp job, và thiết lập của công cụ scan được nạp lại từ registry ngay trước khi scan.

## 6. Pull request còn có một bước kiểm tra riêng

Ngoài pipeline của bạn, mỗi pull request vào nhánh chính còn chạy thêm pipeline `sec-<app>-pr`. Pipeline này do team Security sở hữu và được đặt làm Build Validation bắt buộc. Nó dùng cùng logic scan với envelope. Khác biệt là file YAML của nó nằm trong repo của team Security, nên nó vẫn đáng tin kể cả khi file pipeline của bạn bị sửa. Trong danh sách kiểm tra của PR, nó có tên *Security gate*.

Nếu muốn, bạn có thể đặt pipeline của mình làm Build Validation thứ hai cho PR. Envelope tự nhận ra lần chạy nào do PR kích hoạt, và khi đó nó scan đúng code sẽ có sau khi gộp PR.
