import asyncio
import io
import os
import sys
from PIL import Image

# Add root directory to sys.path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from core.engine import OSINTEngine
from core.models import TargetType
from core.formatters import ReportFormatter


async def run_tests():
    print("==================================================")
    print("  OSINT Suite v2.5: Запуск комплексного теста     ")
    print("==================================================")

    # 1. Test Phone Scanner
    print("\n[+] 1. Тестирование Phone Scanner (+12025550123)...")
    phone_report, phone_html = await OSINTEngine.run_scan("+12025550123", scan_type=TargetType.PHONE)
    print(f"  -> Найдено записей: {phone_report.total_found}, время: {phone_report.execution_time_seconds}s")
    assert phone_report.total_found > 0

    # 2. Test Fast Username Scanner
    print("\n[+] 2. Тестирование Fast Username Scanner (torvalds)...")
    user_report, user_html = await OSINTEngine.run_scan("torvalds", scan_type=TargetType.USERNAME, mode="fast")
    print(f"  -> Проверено сайтов: {user_report.total_scanned}, найдено профилей: {user_report.total_found}, время: {user_report.execution_time_seconds}s")
    assert user_report.total_found > 0

    # 3. Test Domain Scanner
    print("\n[+] 3. Тестирование Domain Scanner (github.com)...")
    domain_report, domain_html = await OSINTEngine.run_scan("github.com", scan_type=TargetType.DOMAIN)
    print(f"  -> Найдено записей/субдоменов: {domain_report.total_found}, время: {domain_report.execution_time_seconds}s")
    assert domain_report.total_found > 0

    # 4. Test Leak & Breach Scanner (EmailRep / HIBP / IntelX)
    print("\n[+] 4. Тестирование Leak & Reputation Scanner (test@gmail.com)...")
    leak_report, leak_html = await OSINTEngine.run_scan("test@gmail.com", scan_type=TargetType.LEAK_REPUTATION)
    print(f"  -> Найдено источников: {leak_report.total_found}, время: {leak_report.execution_time_seconds}s")
    assert leak_report.total_found > 0

    # 5. Test Threat & IoT Scanner (Shodan / Censys / AbuseIPDB)
    print("\n[+] 5. Тестирование Threat & IoT Scanner (1.1.1.1)...")
    infra_report, infra_html = await OSINTEngine.run_scan("1.1.1.1", scan_type=TargetType.INFRA_IOT)
    print(f"  -> Найдено сервисов: {infra_report.total_found}, время: {infra_report.execution_time_seconds}s")
    assert infra_report.total_found > 0

    # 6. Test EXIF Scanner with a generated image
    print("\n[+] 6. Тестирование EXIF & Image Scanner (PimEyes/Metadata)...")
    img_byte_arr = io.BytesIO()
    test_img = Image.new('RGB', (800, 600), color='blue')
    test_img.save(img_byte_arr, format='JPEG')
    exif_report, exif_html = await OSINTEngine.run_scan("sample.jpg", scan_type=TargetType.EXIF, extra_data=img_byte_arr.getvalue())
    print(f"  -> Найдено записей EXIF/Reverse: {exif_report.total_found}, время: {exif_report.execution_time_seconds}s")
    assert exif_report.total_found > 0

    print("\n------------------ Leak Report Telegram Preview ------------------")
    print(ReportFormatter.format_telegram_markdown(leak_report))
    print("------------------------------------------------------------------")

    print("\n✅ ВСЕ МОДУЛИ (ВКЛЮЧАЯ НОВЫЕ) РАБОТАЮТ ИСПРАВНО И БЕЗ СБОЕВ!\n")


if __name__ == "__main__":
    asyncio.run(run_tests())
