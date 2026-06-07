# code
raw_logs = []
processed_logs = []


def clean_logs(log_text):
    """
    Làm sạch dữ liệu log.

    Loại bỏ ký tự đặc biệt ! @ # $
    và tách log bằng dấu ';'.

    Args:
        log_text (str): Chuỗi log thô.

    Returns:
        list: Danh sách log đã làm sạch.
    """
    table = str.maketrans('', '', '!@#$')
    cleaned_text = log_text.translate(table)

    logs = [
        log.strip()
        for log in cleaned_text.split(';')
        if log.strip()
    ]

    return logs


def filter_danger_logs():
    """
    Lọc các log nguy hiểm.

    Returns:
        list: Danh sách log chứa ERROR hoặc CRITICAL.
    """
    return [
        log
        for log in raw_logs
        if "error" in log.lower()
        or "critical" in log.lower()
    ]


def mask_ip_logs(logs):
    """
    Mã hóa địa chỉ IP.

    Che giấu hai cụm số cuối:
    192.168.1.1 -> 192.168.*.*

    Args:
        logs (list): Danh sách log.

    Returns:
        list: Danh sách log đã mã hóa IP.
    """
    masked_logs = []

    for log in logs:
        words = log.split()

        for index, word in enumerate(words):
            if "." in word:
                ip_parts = word.split(".")

                if len(ip_parts) == 4:
                    words[index] = ".".join(
                        [ip_parts[0], ip_parts[1], "*", "*"]
                    )

        masked_logs.append(" ".join(words))

    return masked_logs


def display_menu():
    """
    Hiển thị menu hệ thống.
    """
    print("\n============= SECURITY LOG ANALYZER =============")
    print("1. Nhập và làm sạch dữ liệu Log thô")
    print("2. Lọc các Log cảnh báo mức độ cao (ERROR/CRITICAL)")
    print("3. Mã hóa địa chỉ IP (Masking)")
    print("4. Đóng hệ thống")
    print("=================================================")


def main():
    """
    Chương trình chính.
    """
    global raw_logs
    global processed_logs

    while True:
        display_menu()

        choice = input("Chọn chức năng (1-4): ").strip()

        if choice == "1":
            print("\n--- NẠP DỮ LIỆU LOG ---")

            log_text = input(
                "Nhập chuỗi log thô (cách nhau bởi dấu ;): "
            )

            raw_logs = clean_logs(log_text)

            print(
                f"Đã làm sạch và lưu {len(raw_logs)} dòng log vào hệ thống."
            )

        elif choice == "2":
            print("\n--- LỌC CẢNH BÁO ---")

            if not raw_logs:
                print(
                    "Chưa có dữ liệu log, vui lòng thực hiện chức năng 1"
                )
                continue

            processed_logs = filter_danger_logs()

            if processed_logs:
                print(
                    f"Tìm thấy {len(processed_logs)} cảnh báo nguy hiểm:"
                )

                for log in processed_logs:
                    print(f"- {log}")
            else:
                print("Không tìm thấy cảnh báo nguy hiểm.")

        elif choice == "3":
            print("\n--- MÃ HÓA IP ---")

            if not raw_logs:
                print(
                    "Chưa có dữ liệu log, vui lòng thực hiện chức năng 1"
                )
                continue

            safe_logs = mask_ip_logs(processed_logs)

            if safe_logs:
                print("Báo cáo log an toàn:")

                for index, log in enumerate(safe_logs, start=1):
                    print(f"{index}. {log}")
            else:
                print("Không có log nguy hiểm để mã hóa.")

        elif choice == "4":
            print("Hệ thống đã đóng.")
            break

        else:
            print("Lựa chọn không hợp lệ.")


main()