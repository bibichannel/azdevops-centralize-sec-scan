# Per-app exceptions

File `policies/exceptions/<app>.yaml` có schema giống `policies/exceptions.yaml`, nhưng mọi entry trong đó **tự động chỉ áp dụng cho app `<app>`**: trường `repos:` sẽ bị bỏ qua. Nhờ vậy, khi có nhiều app thì exception của mỗi team nằm ở file riêng, review dễ hơn và không bị conflict.

Exception chung cho nhiều app thì đặt ở `policies/exceptions.yaml`, dùng `repos: [...]` để giới hạn phạm vi.
