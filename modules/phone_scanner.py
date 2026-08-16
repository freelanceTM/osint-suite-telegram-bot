"""Phone OSINT.

The audit confirmed this module works (libphonenumber, offline). Only the
cross-cutting defects were fixed: predictable scan_id, hardcoded
`total_scanned = 7`, and messenger deep links being reported as verified
findings. The telecom logic itself is untouched.
"""

from __future__ import annotations

import time
from typing import Any

import phonenumbers
from phonenumbers import PhoneNumberType, carrier, geocoder, timezone

from core.models import RecordStatus, ScanRecord, ScanReport, TargetType
from modules.base import BaseScanner


class PhoneScanner(BaseScanner):
    name = "Phone Number OSINT"
    target_type = TargetType.PHONE

    async def scan(
        self,
        target: str,
        *,
        mode: str = "fast",
        extra_data: Any | None = None,
        owner_id: int | None = None,
    ) -> ScanReport:
        start_time = time.time()
        cleaned_phone = (target or "").strip().replace(" ", "").replace("-", "")
        if not cleaned_phone.startswith("+") and cleaned_phone.isdigit() and len(cleaned_phone) >= 10:
            cleaned_phone = "+" + cleaned_phone

        report = self.new_report(cleaned_phone, owner_id, module_name="Phone Number OSINT (libphonenumber)")

        try:
            parsed_num = phonenumbers.parse(cleaned_phone, None)
            is_valid = phonenumbers.is_valid_number(parsed_num)
            is_possible = phonenumbers.is_possible_number(parsed_num)

            if not is_possible:
                report.error_message = "Некорректный номер телефона (недопустимая длина или формат)."
                report.execution_time_seconds = round(time.time() - start_time, 2)
                return report

            # Formatting
            formatted_e164 = phonenumbers.format_number(parsed_num, phonenumbers.PhoneNumberFormat.E164)
            formatted_intl = phonenumbers.format_number(parsed_num, phonenumbers.PhoneNumberFormat.INTERNATIONAL)
            formatted_nat = phonenumbers.format_number(parsed_num, phonenumbers.PhoneNumberFormat.NATIONAL)

            # Metadata
            region_code = phonenumbers.region_code_for_number(parsed_num)
            country_name = geocoder.country_name_for_number(parsed_num, "ru") or geocoder.country_name_for_number(
                parsed_num, "en"
            )
            city_location = geocoder.description_for_number(parsed_num, "ru") or geocoder.description_for_number(
                parsed_num, "en"
            )
            carrier_name = (
                carrier.name_for_number(parsed_num, "ru")
                or carrier.name_for_number(parsed_num, "en")
                or "Не определен / Виртуальный"
            )
            time_zones = list(timezone.time_zones_for_number(parsed_num))

            # Number Type
            num_type = phonenumbers.number_type(parsed_num)
            type_mapping = {
                PhoneNumberType.MOBILE: "Мобильный (Mobile)",
                PhoneNumberType.FIXED_LINE: "Городской (Fixed Line)",
                PhoneNumberType.FIXED_LINE_OR_MOBILE: "Городской / Мобильный",
                PhoneNumberType.TOLL_FREE: "Бесплатный номер (Toll-Free)",
                PhoneNumberType.PREMIUM_RATE: "Платный номер (Premium)",
                PhoneNumberType.SHARED_COST: "Разделенная стоимость",
                PhoneNumberType.VOIP: "IP-телефония (VoIP / Виртуальный)",
                PhoneNumberType.PERSONAL_NUMBER: "Персональный номер",
                PhoneNumberType.PAGER: "Пейджер",
                PhoneNumberType.UAN: "UAN (Универсальный номер)",
                PhoneNumberType.UNKNOWN: "Неизвестный тип",
            }
            type_str = type_mapping.get(num_type, "Другой")

            digits_only = formatted_e164.replace("+", "")

            # 1. Geo & Carrier Record
            report.add_record(
                ScanRecord(
                    source="Регион и Оператор связи",
                    category="Telecom Data",
                    status=RecordStatus.FOUND,
                    title=f"{country_name} ({city_location}) — {carrier_name}",
                    details={
                        "country": country_name,
                        "location": city_location,
                        "carrier": carrier_name,
                        "iso_country_code": region_code,
                        "line_type": type_str,
                        "timezones": time_zones,
                    },
                )
            )

            # 2. Formats
            report.add_record(
                ScanRecord(
                    source="Стандарты номеров",
                    category="Formatting",
                    status=RecordStatus.FOUND,
                    title=f"E.164: {formatted_e164} | Нац: {formatted_nat}",
                    details={
                        "e164": formatted_e164,
                        "international": formatted_intl,
                        "national": formatted_nat,
                        "is_valid": is_valid,
                    },
                )
            )

            # 3. Direct Messengers links
            report.add_record(
                ScanRecord(
                    source="WhatsApp Web Chat",
                    category="Messenger Links",
                    url=f"https://wa.me/{digits_only}",
                    status=RecordStatus.EXTERNAL_LINK,
                    title="Ссылка на чат (наличие аккаунта НЕ проверялось)",
                )
            )

            report.add_record(
                ScanRecord(
                    source="Telegram Direct Link",
                    category="Messenger Links",
                    url=f"https://t.me/+{digits_only}",
                    status=RecordStatus.EXTERNAL_LINK,
                    title="Ссылка на чат (наличие аккаунта НЕ проверялось)",
                )
            )

            # viber:// is not http(s); rendered as plain text, never as a link (S13).
            report.add_record(
                ScanRecord(
                    source="Viber Deep Link",
                    category="Messenger Links",
                    status=RecordStatus.EXTERNAL_LINK,
                    title=f"viber://chat?number=%2B{digits_only} (наличие аккаунта НЕ проверялось)",
                )
            )

        except phonenumbers.NumberParseException as exc:
            report.error_message = f"Не удалось разобрать номер: {exc}"

        # Sources actually inspected: geo/carrier, formats, line type.
        report.total_scanned = 3
        report.execution_time_seconds = round(time.time() - start_time, 2)
        return report
