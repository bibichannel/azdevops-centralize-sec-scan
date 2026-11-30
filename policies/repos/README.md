# Per-app policy overrides

File `policies/repos/<app>.yaml` (trong đó `<app>` là `name` trong `apps/registry.yaml`) được merge đè lên `policies/security-gates.yaml` cho riêng app đó. Chỉ có thể override 3 mục: `enforcement`, `tools.<tool>.*` và `max_annotations`. Các quy tắc về exception (thời hạn tối đa, bắt buộc fingerprint) luôn áp dụng chung cho mọi app.

Ví dụ: onboard một repo legacy ở chế độ audit trong 2 tuần đầu.

```yaml
version: 1
enforcement:
  pr: audit
  ci: audit
tools:
  trivy:
    unfixed_is_warning: true
```

Override được hiển thị trong summary của mỗi lần chạy (dòng *Policy override*).
