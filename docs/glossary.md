# Thuật ngữ

Trang này giải thích các từ hay gặp trong tài liệu. Nếu bạn mới làm quen với Azure DevOps hoặc với project này, hãy đọc lướt trang này trước.

## Azure DevOps

- Pipeline: Một chuỗi bước tự động chạy khi có thay đổi trong repo, ví dụ build code, chạy test, deploy. Pipeline được mô tả trong một file YAML, thường tên là `azure-pipelines.yml`.
- Stage, job, step: Ba cấp chia nhỏ một pipeline. Một pipeline gồm nhiều stage (ví dụ "build", "deploy"). Mỗi stage gồm một hoặc nhiều job. Mỗi job chạy trên một máy và gồm nhiều step, mỗi step là một lệnh hoặc một task.
- Agent: Máy thực sự chạy job. Microsoft-hosted agent là máy ảo do Microsoft cấp, mỗi job một máy mới. Self-hosted agent là máy do bạn tự dựng và tự quản lý.
- Parallel job: Số job được chạy cùng lúc trong organization. Nếu chỉ có một parallel job thì các job phải xếp hàng chờ nhau.
- Template và `extends`: Template là một file YAML dùng lại được. Khi file pipeline của app ghi `extends: template: ...`, pipeline đó được dựng từ template này. Template có thể thêm bước vào trước và sau phần của app.
- Pull request (PR): Yêu cầu gộp code từ một nhánh vào nhánh khác, thường là vào `main`. Người khác xem và duyệt trước khi gộp.
- Branch policy: Luật đặt trên một nhánh, ví dụ "mọi thay đổi vào `main` phải qua PR" hoặc "PR phải có người duyệt".
- Build Validation: Một loại branch policy. Mỗi khi có PR, Azure DevOps tự chạy một pipeline. Nếu pipeline fail, PR không gộp được.
- Required reviewer: Branch policy bắt buộc một người hoặc một nhóm phải duyệt PR. Có thể giới hạn cho một file cụ thể, ví dụ chỉ khi PR sửa `azure-pipelines.yml`.
- Environment, service connection: Environment đại diện cho nơi deploy, ví dụ `dev-01-prod`. Service connection lưu thông tin đăng nhập để pipeline vào được hệ thống bên ngoài, ví dụ Azure hoặc container registry.
- Required template check: Một luật gắn lên environment hoặc service connection. Pipeline chỉ dùng được resource đó nếu nó `extends` đúng một template đã chỉ định.
- PAT (Personal Access Token): Một chuỗi bí mật thay cho mật khẩu, dùng khi script gọi API của Azure DevOps. PAT có quyền giới hạn và có ngày hết hạn.
- Build service: Tài khoản mà Azure DevOps dùng để chạy pipeline. Quyền của tài khoản này quyết định pipeline đọc được repo nào.

## Project này

- cicd-security: Repo của team Security. Repo chứa template, script, cấu hình của các công cụ scan, và luật quyết định khi nào chặn.
- Team Security, team app: Team Security quản lý repo cicd-security. Team app là team viết và vận hành một ứng dụng, họ tự lo build và deploy.
- Envelope: Template chính của project (`templates/envelope.yml`). Mọi pipeline của app phải `extends` envelope. Envelope tự thêm các stage bảo mật vào trước build và trước deploy.
- Stage bảo mật: Hai stage mà envelope thêm vào. `security_source` scan code trước khi build. `security_image` scan container image sau khi build và trước khi deploy.
- Scanner (công cụ scan): Chương trình tìm lỗi bảo mật. Project dùng Gitleaks (tìm mật khẩu, token lỡ commit vào code), Semgrep (tìm lỗi trong code), Trivy (tìm thư viện có lỗ hổng đã biết) và Trivy image (tìm lỗ hổng trong container image).
- Finding: Một lỗi mà scanner tìm thấy, ví dụ một token trong file `config.py` dòng 12.
- Severity: Mức nghiêm trọng của một finding: `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`.
- Gate: Bước đọc kết quả của mọi scanner rồi quyết định pass hay fail. Nếu gate fail, các stage phía sau không chạy.
- Fail closed: Khi không chắc kết quả, gate chọn fail. Ví dụ scanner bị lỗi giữa chừng thì gate fail, thay vì coi như không có lỗi.
- Registry: File `apps/registry.yaml`. Đây là danh sách các app được quản lý, mỗi app dùng công cụ scan nào và có bắt buộc build image không.
- Policy: Các file trong `policies/`. Policy quy định mức severity nào thì chặn, mức nào chỉ cảnh báo.
- Exception: Giấy phép bỏ qua một finding cụ thể, ví dụ một cảnh báo sai. Exception do team Security duyệt và tự hết hạn sau tối đa 90 ngày.
- Kill switch: Cách tạm nới gate khi có sự cố, ví dụ một scanner bản mới báo sai hàng loạt. Kill switch do team Security duyệt và tự hết hạn sau tối đa 30 ngày.
- Audit và enforce: Hai chế độ của gate. Ở chế độ enforce, lỗi làm fail pipeline. Ở chế độ audit, lỗi chỉ hiện thành cảnh báo. Audit hay dùng trong vài tuần đầu khi mới áp dụng cho một app.
- Tag và pin: Tag là tên gắn cố định vào một commit, ví dụ `v2`. Khi pipeline của app pin envelope theo tag `v2`, nó luôn dùng code tại commit đó, dù nhánh `main` có thay đổi.
- Compliance audit: Pipeline chạy hằng ngày, kiểm tra xem mọi app có dùng envelope đúng cách không, và báo những gì bị thiếu hoặc bị sửa.
- SBOM: Danh sách mọi thành phần (thư viện, gói) có trong code hoặc trong image. Dùng để tra cứu khi một lỗ hổng mới được công bố.
- PR gate (`sec-<app>-pr`): Pipeline do team Security sở hữu, chạy cho mỗi PR vào nhánh chính của app thông qua Build Validation.
