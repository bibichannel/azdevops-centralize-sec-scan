# Image scanning (không cần registry)

Security team **không build image**. Team app build image theo cách của họ trong `buildStages`, lưu nó thành pipeline artifact bằng module `save-image`, và stage `security_image` của envelope scan chính artifact đó.

```
security_source ──► buildStages của team ─────────────────────► security_image ──► deployStages
                      docker build (cách nào cũng được)          download artifact
                      modules/steps/save-image.yml               prepare-image-scan.sh (kiểm tra sha256)
                        docker save → image.tar                  trivy-image  (OS + language packages + secrets)
                        image-metadata.json (commit, sha256)     sbom.sh image (CycloneDX)
                        publish artifact "image"                 GATE (tools.trivy-image)
```

Deploy stage chỉ chạy khi `security_image` pass, và nên deploy **chính file đã scan** (`docker load` artifact rồi push). Hướng dẫn cho team app: [for-app-teams.md](for-app-teams.md#2-nếu-bạn-build-container-image).

## Cấu hình trong registry

```yaml
defaults:
  image:
    required: false          # app nào không có image thì stage image chỉ ghi "nothing to scan"
    tools: [trivy-image]     # scanner cho image (TOOL_TARGET=image)

apps:
  - name: dev-01
    image:
      required: true         # pipeline của dev-01 BẮT BUỘC publish image, nếu không stage image fail
```

`image.required` là cách Security team nói "app này chắc chắn chạy bằng container": nếu team quên (hoặc cố ý bỏ) `save-image`/`imageArtifact`, pipeline không deploy được. Với app không có image, để `false`: stage `security_image` vẫn có mặt (để compliance audit thấy) nhưng chỉ in thông báo.

## Ngưỡng

```yaml
# policies/security-gates.yaml
tools:
  trivy-image:
    enabled: true
    fail_on: [CRITICAL]
    warn_on: [HIGH]
    unfixed_is_warning: true   # CVE chưa có bản vá chỉ là warning: team không sửa được bằng cách nâng version
```

Secret nằm trong layer của image luôn là `CRITICAL` (chặn). Có thể đổi bộ scanner bằng setting `TRIVY_IMAGE_SCANNERS` (mặc định `vuln,secret`).

## Tính toàn vẹn

- `save-image` ghi `tar_sha256`; `prepare-image-scan.sh` tính lại và fail nếu không khớp (artifact bị thay sau khi lưu).
- `image-metadata.json` ghi commit của run; nếu khác commit mà stage image đang chạy, gate ghi warning.
- `save-image` là script inline (không checkout thêm repo), nên không làm thay đổi cấu trúc thư mục của job build của team.

## SBOM

`scripts/sbom.sh` sinh CycloneDX bằng image Trivy đã pin:
- `sbom/source.cdx.json`: dependency manifest của repo (stage source, không chạy ở PR).
- `sbom/image.cdx.json`: toàn bộ package trong image.

SBOM không gate, được publish trong artifact `security-reports-*`. Tắt cho một app bằng setting `SBOM: false`.

## Pipeline do security sở hữu thì sao?

`sec-<app>-pr`, `-full`, `-ci` chỉ scan **source**: chúng không biết team build image thế nào. Image chỉ được scan trong pipeline của app (envelope). Nếu cần scan image định kỳ (CVE mới công bố sau khi build), nên scan image trong registry bằng công cụ của registry (ví dụ Defender for Containers) hoặc thêm một pipeline riêng; ngoài phạm vi repo này.
