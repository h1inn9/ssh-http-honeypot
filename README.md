# Honeypot Network — Hệ Thống Honeypot Đa Dịch Vụ & Phân Tích Hành Vi Tấn Công

Hệ thống Honeypot mạng phân tán tích hợp đa dịch vụ (SSH Honeypot & HTTP Honeypot), tự động thu thập nhật ký truy cập bất thường theo thời gian thực, chuẩn hóa dữ liệu, trích xuất chỉ số xâm phạm (IOC - Indicators of Compromise), tự động ánh xạ ma trận kỹ thuật tấn công **MITRE ATT&CK**, và trực quan hóa toàn diện trên giao diện Web Dashboard.

---

## 1. Kiến Trúc Hệ Thống

```
                    +---------------------------+
                    |       KẺ TẤN CÔNG         |
                    +-------------+-------------+
                                  |
               +------------------+------------------+
               |                                     |
               v                                     v
    +----------------------+              +----------------------+
    |     SSH Honeypot     |              |    HTTP Honeypot     |
    |     (Port 2222)      |              |     (Port 8080)      |
    |   Fake Ubuntu Shell  |              |   Fake WordPress     |
    +----------+-----------+              +----------+-----------+
               |                                     |
               +------------------+------------------+
                                  | HTTP POST /api/events
                                  v
                    +---------------------------+
                    |      Backend Pipeline     |
                    |        (Port 9090)        |
                    |   - Ingestion (Buffer)    |
                    |   - Normalizer            |
                    |   - IOC Extractor         |
                    |   - MITRE ATT&CK Mapper   |
                    +-------------+-------------+
                                  |
                                  v
                    +---------------------------+
                    |    PostgreSQL Database    |
                    |        (Port 5432)        |
                    |   - events                |
                    |   - iocs                  |
                    |   - attack_mappings       |
                    +-------------+-------------+
                                  ^
                                  | Query data
                    +-------------+-------------+
                    |   Web Dashboard & API     |
                    |        (Port 9090)        |
                    |   Chart.js / Go Templates|
                    +---------------------------+
```

### Các thành phần chính:
1. **SSH Honeypot (`:2222`)**: Sử dụng thư viện `golang.org/x/crypto/ssh`, mô phỏng dịch vụ SSH Ubuntu, chấp nhận mọi mật khẩu và cung cấp shell tương tác giả lập (`whoami`, `id`, `uname`, `ls`, `cat /etc/passwd`, v.v.). Đảm bảo **an toàn tuyệt đối** do không gọi bất kỳ lệnh hệ thống thật nào.
2. **HTTP Honeypot (`:8080`)**: Mô phỏng website WordPress với các trang quản trị (`/wp-login.php`, `/wp-admin/`, `/admin`). Ghi nhận 100% request (kể cả lỗi 404, dò quét thư mục, SQL Injection, Path Traversal, XSS, Command Injection).
3. **Backend & Processing Pipeline (`:9090`)**:
   - **Ingestion & Normalizer**: Tiếp nhận sự kiện qua kênh Go channel bất đồng bộ, chuẩn hóa trường dữ liệu và làm sạch nội dung.
   - **IOC Extractor**: Tự động nhận diện và bóc tách IP kẻ tấn công, thông tin đăng nhập (credential), chuỗi tấn công (payload) và User-Agent khả nghi.
   - **MITRE ATT&CK Mapper**: Nhận diện hành vi và ánh xạ tới 11 kỹ thuật tấn công tiêu chuẩn (T1110.001, T1190, T1059.004, T1082, T1083, v.v.).
4. **PostgreSQL Database (`:5432`)**: Lưu trữ sự kiện, IOC và Attack Mapping có quan hệ ràng buộc và index tối ưu truy vấn thời gian.
5. **Dashboard & REST API (`:9090`)**: Giao diện trực quan hóa dữ liệu sử dụng Go `html/template` và Chart.js 4.x.

---

## 2. Yêu Cầu Môi Trường

- **Docker** & **Docker Compose** (phiên bản khuyến nghị: Docker Engine 24+, Compose v2).
- **Go** (tùy chọn, phiên bản 1.22+ trở lên nếu muốn biên dịch trực tiếp trên máy trạm).

---

## 3. Cài Đặt và Khởi Động

### Khởi động toàn bộ dịch vụ qua Docker Compose:

```bash
# Clone hoặc tải repository về máy
cd Project1

# Biên dịch và khởi chạy 4 containers nền
docker compose up -d --build
```

### Kiểm tra trạng thái hoạt động:

```bash
docker compose ps
```

Các cổng truy cập mặc định:
- **Web Dashboard**: [http://localhost:9090](http://localhost:9090)
- **HTTP Honeypot**: [http://localhost:8080](http://localhost:8080)
- **SSH Honeypot**: `localhost:2222`
- **PostgreSQL**: `localhost:5432` (user: `honeypot`, db: `honeypot_db`)

---

## 4. Hướng Dẫn Kiểm Thử

### Cách 1: Chạy kịch bản tự động

```bash
bash scripts/test_attacks.sh
```

Kịch bản kiểm thử sẽ tự động thực hiện:
- Dò quét mật khẩu đăng nhập SSH / HTTP Brute Force
- Tấn công SQL Injection (`' OR '1'='1`, `UNION SELECT`)
- Khai thác Directory Traversal (`/../../../../etc/passwd`)
- Thử nghiệm Command Injection (`cmd=;cat /etc/passwd`)
- Rà quét đường dẫn nhạy cảm (`/.env`, `/phpmyadmin`, `/config.php`)
- Tấn công Cross-Site Scripting (XSS)

### Cách 2: Kiểm thử thủ công

#### Đăng nhập thử vào SSH Honeypot:
```bash
ssh -p 2222 root@localhost
# Nhập mật khẩu bất kỳ (ví dụ: password123)
# Thử các lệnh giả lập: whoami, id, uname -a, cat /etc/passwd, exit
```

#### Gửi payload HTTP:
```bash
# Thử khai thác Path Traversal
curl.exe "http://localhost:8080/../../../../etc/passwd"

# Thử SQL Injection
curl.exe -X POST "http://localhost:8080/wp-login.php" -d "username=admin&password=' OR '1'='1"
```

---

## 5. Danh Mục API Endpoints

| Phương thức | Đường dẫn | Chức năng | Định dạng trả về |
|---|---|---|---|
| `GET` | `/` | Giao diện tổng quan Dashboard | HTML |
| `GET` | `/events` | Giao diện danh sách sự kiện | HTML |
| `GET` | `/iocs` | Giao diện danh mục chỉ số xâm phạm (IOC) | HTML |
| `GET` | `/attacks` | Giao diện ma trận MITRE ATT&CK | HTML |
| `POST` | `/api/events` | API Honeypot đẩy sự kiện về backend | JSON (`{"id":"...","status":"ok"}`) |
| `GET` | `/api/events` | Truy vấn sự kiện (hỗ trợ filter: `type`, `source_ip`, `limit`) | JSON mảng Event |
| `GET` | `/api/iocs` | Truy vấn danh sách chỉ báo IOC đã trích xuất | JSON mảng IOC |
| `GET` | `/api/attacks` | Truy vấn danh sách ánh xạ kỹ thuật MITRE ATT&CK | JSON mảng AttackMapping |
| `GET` | `/api/stats` | Thống kê số lượng, Top IP, Top kỹ thuật cho biểu đồ | JSON Stats |

---

## 6. Ma Trận Ánh Xạ MITRE ATT&CK

Hệ thống tích hợp bộ quy tắc phân tích tự động nhận diện các kỹ thuật tấn công sau:

| Mã Kỹ Thuật | Tên Kỹ Thuật (Technique) | Chiến Thuật (Tactic) | Dấu Hiệu Nhận Biết |
|---|---|---|---|
| **T1110.001** | Password Guessing | Credential Access (TA0006) | Thử đăng nhập SSH hoặc HTTP login |
| **T1190** | Exploit Public-Facing App | Initial Access (TA0001) | Payload chứa dấu hiệu SQLi, RCE, traversal |
| **T1059.004** | Unix Shell | Execution (TA0002) | Mọi session SSH có thực thi lệnh |
| **T1082** | System Information Discovery | Discovery (TA0007) | Lệnh `uname`, `hostname` hoặc thăm dò file hệ thống |
| **T1033** | System Owner/User Discovery | Discovery (TA0007) | Lệnh `whoami`, `id` |
| **T1083** | File and Directory Discovery | Discovery (TA0007) | Lệnh `ls`, `pwd` hoặc đọc `/etc/passwd` |
| **T1595.002** | Vulnerability Scanning | Reconnaissance (TA0043) | User-Agent chứa `sqlmap`, `nikto`, `nmap` |
| **T1059.007** | JavaScript | Execution (TA0002) | Payload chứa thẻ `<script>` hoặc mã XSS |
| **T1005** | Data from Local System | Collection (TA0009) | Lệnh `cat /etc/passwd` |
| **T1078** | Valid Accounts | Initial Access (TA0001) | Đăng nhập SSH bằng các tài khoản chuẩn |
| **T1105** | Ingress Tool Transfer | Command and Control (TA0011) | Lệnh tải file `curl`, `wget` |

---

## 7. Cấu Trúc Thư Mục

```
.
├── cmd/
│   ├── backend/             # Entrypoint dịch vụ Backend API & Pipeline
│   │   ├── Dockerfile
│   │   └── main.go
│   ├── http-honeypot/       # Entrypoint dịch vụ HTTP Honeypot
│   │   ├── Dockerfile
│   │   └── main.go
│   └── ssh-honeypot/        # Entrypoint dịch vụ SSH Honeypot
│       ├── Dockerfile
│       └── main.go
├── internal/
│   ├── analysis/            # Module phân tích IOC & MITRE ATT&CK
│   │   ├── ioc_extractor.go
│   │   └── mitre_mapper.go
│   ├── api/                 # Bộ điều hướng router và handlers (API & Dashboard)
│   │   ├── dashboard_handler.go
│   │   ├── event_handler.go
│   │   ├── query_handler.go
│   │   └── router.go
│   ├── config/              # Quản lý nạp cấu hình hệ thống
│   │   └── config.go
│   ├── dashboard/           # Templates HTML và CSS giao diện người dùng
│   │   └── templates/
│   │       ├── attacks.html
│   │       ├── events.html
│   │       ├── index.html
│   │       ├── iocs.html
│   │       └── layout.html
│   ├── httppot/             # Logic máy chủ HTTP Honeypot & templates
│   │   ├── handler.go
│   │   ├── server.go
│   │   └── templates/
│   ├── models/              # Định nghĩa dữ liệu (Event, IOC, AttackMapping)
│   │   ├── attack.go
│   │   ├── event.go
│   │   └── ioc.go
│   ├── pipeline/            # Luồng xử lý dữ liệu: Ingestion, Normalizer, Storage
│   │   ├── ingestion.go
│   │   ├── normalizer.go
│   │   └── storage.go
│   └── sshpot/              # Logic SSH Honeypot & Fake Ubuntu shell
│       ├── fakeshell.go
│       ├── handler.go
│       └── server.go
├── migrations/              # SQL khởi tạo bảng & index PostgreSQL
│   └── 001_init.sql
├── scripts/                 # Kịch bản sinh key & test tấn công
│   ├── generate_ssh_hostkey.go
│   └── test_attacks.sh
├── docker-compose.yml       # Cấu hình triển khai đa container
├── go.mod
├── go.sum
├── hostkey                  # SSH Private Key (RSA 2048-bit)
└── README.md
```

---

## 8. Lưu Ý An Toàn Bảo Mật

- **Môi trường cách ly**: Tất cả các dịch vụ honeypot đều được triển khai bên trong mạng ảo cách ly của Docker (`honeypot-net`).
- **Không thực thi lệnh thật**: Trình xử lý shell của SSH Honeypot hoàn toàn là giả lập (hardcoded output), **tuyệt đối không sử dụng `os/exec`** để chạy lệnh trên hệ điều hành chủ hoặc container.
- **Giới hạn tài nguyên & Request Size**: HTTP Honeypot giới hạn kích thước body bằng `io.LimitReader(10KB)` để ngăn chặn tấn công từ chối dịch vụ (DoS / memory exhaustion).
- **Mật khẩu an toàn**: Không cho phép bất kỳ truy cập thành công nào vào hệ thống thật; các phản hồi đăng nhập luôn thông báo thất bại (`Invalid credentials`).

