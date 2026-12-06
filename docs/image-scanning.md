# Scan container image (không cần registry)

Trang này mô tả cách một container image được scan trước khi deploy.

Team Security không build image thay team app. Team app tự build image theo cách của họ, trong các stage build của mình. Sau đó họ lưu image thành một file bằng module `save-image`. Stage `security_image` của envelope scan đúng file đó.

```
security_source ──► buildStages của team ─────────────────────► security_image ──► deployStages
                      docker build (cách nào cũng được)          tải artifact về
                      modules/steps/save-image.yml               prepare-image-scan.sh (kiểm tra sha256)
                        docker save → image.tar                  trivy-image (gói hệ điều hành, thư viện, secret)
                        image-metadata.json (commit, sha256)     sbom.sh image (CycloneDX)
                        publish artifact "image"                 GATE (tools.trivy-image)
```

Stage deploy chỉ chạy khi `security_image` pass. Khi deploy, team nên dùng đúng file image đã được scan: tải artifact về, `docker load`, rồi push lên registry. Hướng dẫn cho team app nằm ở [for-app-teams.md](for-app-teams.md#2-nếu-bạn-build-container-image).

## Cấu hình trong registry

```yaml
defaults:
  image:
    required: false          # app không có image: stage image chỉ ghi "nothing to scan"
    tools: [trivy-image]     # công cụ scan image

apps:
  - name: dev-01
    image:
      required: true         # pipeline của dev-01 BẮT BUỘC publish image, nếu không stage image fail
```

`image.required: true` nghĩa là team Security biết chắc app này chạy bằng container. Nếu team app quên thêm `save-image` hoặc `imageArtifact`, hoặc cố ý bỏ đi, pipeline sẽ không deploy được.

Với app không có image, để `false`. Stage `security_image` vẫn xuất hiện trong pipeline, để compliance audit thấy được, nhưng nó chỉ in một thông báo.

## Mức chặn

```yaml
# policies/security-gates.yaml
tools:
  trivy-image:
    enabled: true
    fail_on: [CRITICAL]
    warn_on: [HIGH]
    unfixed_is_warning: true   # lỗ hổng chưa có bản vá chỉ là cảnh báo
```

Dòng `unfixed_is_warning: true` có lý do: nếu một lỗ hổng chưa có bản vá, team app không thể sửa bằng cách nâng phiên bản. Chặn trong trường hợp đó chỉ làm team bị kẹt.

Secret nằm trong image luôn được tính là `CRITICAL` và luôn bị chặn. Muốn đổi những gì Trivy tìm, dùng thiết lập `TRIVY_IMAGE_SCANNERS` (mặc định là `vuln,secret`, tức tìm lỗ hổng và secret).

## Bảo đảm scan đúng file

- `save-image` ghi lại mã sha256 của file image (`tar_sha256`). Trước khi scan, `prepare-image-scan.sh` tính lại mã này. Nếu hai mã khác nhau, nghĩa là file đã bị thay sau khi lưu, và bước scan fail.
- `image-metadata.json` ghi commit của lần chạy. Nếu commit này khác với commit mà stage image đang chạy, gate ghi một cảnh báo.
- `save-image` là một script viết thẳng trong step, không checkout thêm repo nào. Vì vậy nó không làm thay đổi cấu trúc thư mục trong job build của team.

## SBOM

SBOM là danh sách mọi thành phần có trong code hoặc trong image. Khi một lỗ hổng mới được công bố, bạn tra SBOM để biết app nào bị ảnh hưởng. `scripts/sbom.sh` sinh SBOM theo định dạng CycloneDX bằng Trivy:

- `sbom/source.cdx.json`: các thư viện mà code khai báo. File này sinh ở stage source, không sinh khi chạy cho PR.
- `sbom/image.cdx.json`: mọi gói có trong image.

SBOM không bao giờ chặn pipeline. Nó được lưu trong artifact `security-reports-*`. Muốn tắt cho một app, đặt thiết lập `SBOM: false`.

## Còn các pipeline do team Security sở hữu thì sao?

Các pipeline `sec-<app>-pr`, `-full` và `-ci` chỉ scan code. Chúng không biết team app build image thế nào, nên không scan image. Image chỉ được scan trong pipeline của app, thông qua envelope.

Một image đã build có thể bị phát hiện lỗ hổng mới vài tuần sau đó. Muốn bắt những lỗ hổng này, hãy dùng công cụ scan của container registry (ví dụ Defender for Containers) hoặc tạo một pipeline riêng. Việc đó nằm ngoài phạm vi repo này.
