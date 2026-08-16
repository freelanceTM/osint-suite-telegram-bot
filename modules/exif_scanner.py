"""EXIF / image intelligence.

Audit fixes:
  * S14 — no size limit and no `Image.MAX_IMAGE_PIXELS` guard (decompression
    bomb). Both are enforced now.
  * Phase 2.5 — Telegram strips EXIF from compressed photos, but the bot still
    reported "Найдено: 4" (file properties + three static links), creating the
    illusion of analysis. Reverse-image links are now EXTERNAL_LINK (not
    counted), and the report explicitly says when no EXIF was present and why.
  * Phase 2.8 — total_scanned counts the metadata groups actually inspected.
"""

from __future__ import annotations

import io
import time
from typing import Any

from PIL import ExifTags, Image, UnidentifiedImageError

from core.config import get_settings
from core.logging_conf import get_logger
from core.models import RecordStatus, ScanRecord, ScanReport, TargetType
from modules.base import BaseScanner

logger = get_logger(__name__)


class ImageTooLargeError(ValueError):
    pass


class ExifScanner(BaseScanner):
    name = "EXIF & Image Intelligence"
    target_type = TargetType.EXIF

    @staticmethod
    def _to_degrees(value: Any) -> float | None:
        try:
            d, m, s = (float(v) for v in value[:3])
        except (TypeError, ValueError, IndexError, ZeroDivisionError):
            return None
        return d + (m / 60.0) + (s / 3600.0)

    async def scan(
        self,
        target: str,
        *,
        mode: str = "fast",
        extra_data: Any | None = None,
        owner_id: int | None = None,
    ) -> ScanReport:
        return self.extract_exif(extra_data if isinstance(extra_data, bytes) else b"", target, owner_id)

    def extract_exif(self, image_bytes: bytes, filename: str = "image.jpg", owner_id: int | None = None) -> ScanReport:
        settings = get_settings()
        started = time.time()
        report = self.new_report(filename, owner_id, module_name="EXIF & Image Intelligence (Pillow)")

        if not image_bytes:
            report.error_message = "Файл изображения не передан."
            report.execution_time_seconds = round(time.time() - started, 2)
            return report

        # S14: hard size cap before decoding.
        if len(image_bytes) > settings.max_image_bytes:
            report.error_message = (
                f"Файл слишком большой: {len(image_bytes) // 1024} КБ (лимит {settings.max_image_bytes // 1024} КБ)."
            )
            report.execution_time_seconds = round(time.time() - started, 2)
            return report

        previous_limit = Image.MAX_IMAGE_PIXELS
        Image.MAX_IMAGE_PIXELS = settings.max_image_pixels  # decompression-bomb guard
        groups_checked = 0
        exif_found = False

        try:
            image = Image.open(io.BytesIO(image_bytes))
            image.verify()  # detects truncated/corrupt files cheaply
            image = Image.open(io.BytesIO(image_bytes))  # re-open: verify() consumes the file

            groups_checked += 1
            metadata = {
                "format": image.format,
                "mode": image.mode,
                "dimensions": f"{image.width}x{image.height}",
                "size_kb": round(len(image_bytes) / 1024, 2),
            }
            report.add_record(
                ScanRecord(
                    source="Свойства файла",
                    category="Image Specs",
                    status=RecordStatus.FOUND,
                    title=f"{image.format} {image.width}x{image.height} px ({metadata['size_kb']} КБ)",
                    confidence="high",
                    details=metadata,
                )
            )

            raw_exif = image.getexif()
            exif_dict: dict[str, Any] = {}
            gps_info: dict[str, Any] = {}

            if raw_exif:
                for tag_id, value in raw_exif.items():
                    tag = ExifTags.TAGS.get(tag_id, tag_id)
                    if tag == "GPSInfo":
                        try:
                            for sub_id in value:
                                gps_info[ExifTags.GPSTAGS.get(sub_id, sub_id)] = value[sub_id]
                        except (TypeError, KeyError) as exc:
                            logger.info("Malformed GPSInfo block: %s", exc)
                    elif isinstance(value, (str, int, float)):
                        exif_dict[str(tag)] = value
                    elif isinstance(value, bytes):
                        exif_dict[str(tag)] = value.decode("utf-8", errors="ignore")

            camera_make = str(exif_dict.get("Make", "")).strip()
            camera_model = str(exif_dict.get("Model", "")).strip()
            software = str(exif_dict.get("Software", "")).strip()
            taken_at = str(exif_dict.get("DateTime", exif_dict.get("DateTimeOriginal", ""))).strip()

            groups_checked += 1
            if camera_make or camera_model:
                exif_found = True
                report.add_record(
                    ScanRecord(
                        source="Оборудование и камера",
                        category="Device Metadata",
                        status=RecordStatus.FOUND,
                        title=f"Устройство: {camera_make} {camera_model}".strip(),
                        confidence="high",
                        details={"make": camera_make, "model": camera_model, "software": software},
                    )
                )

            groups_checked += 1
            if taken_at:
                exif_found = True
                report.add_record(
                    ScanRecord(
                        source="Временные метки",
                        category="Timeline",
                        status=RecordStatus.FOUND,
                        title=f"Дата съёмки: {taken_at}",
                        confidence="high",
                        details={"date_time_original": taken_at},
                    )
                )

            groups_checked += 1
            if software:
                exif_found = True
                report.add_record(
                    ScanRecord(
                        source="Программное обеспечение",
                        category="Software",
                        status=RecordStatus.FOUND,
                        title=f"Редактор / ОС: {software}",
                        confidence="high",
                        details={"software": software},
                    )
                )

            groups_checked += 1
            if gps_info:
                lat = self._to_degrees(gps_info.get("GPSLatitude"))
                lon = self._to_degrees(gps_info.get("GPSLongitude"))
                if lat is not None and lon is not None:
                    if str(gps_info.get("GPSLatitudeRef", "N")).upper() != "N":
                        lat = -lat
                    if str(gps_info.get("GPSLongitudeRef", "E")).upper() != "E":
                        lon = -lon
                    exif_found = True
                    maps_url = f"https://www.google.com/maps?q={lat},{lon}"
                    report.add_record(
                        ScanRecord(
                            source="GPS-геолокация",
                            category="Geolocation",
                            url=maps_url,
                            status=RecordStatus.FOUND,
                            title=f"📍 Координаты: {lat:.6f}, {lon:.6f}",
                            confidence="high",
                            details={
                                "latitude": lat,
                                "longitude": lon,
                                "google_maps": maps_url,
                                "openstreetmap": f"https://www.openstreetmap.org/?mlat={lat}&mlon={lon}#map=16/{lat}/{lon}",
                            },
                        )
                    )

            if not exif_found:
                report.add_record(
                    ScanRecord(
                        source="EXIF-метаданные",
                        category="Image Specs",
                        status=RecordStatus.NOT_FOUND,
                        title="EXIF отсутствует",
                        details={
                            "why": (
                                "Telegram удаляет EXIF при отправке изображения как «фото» (сжатие). "
                                "Отправьте файл как «документ», чтобы сохранить метаданные."
                            )
                        },
                    )
                )
                report.add_warning(
                    "EXIF не найден. Если вы отправляли изображение как фото — Telegram вырезал метаданные; "
                    "повторите отправку файлом (документом)."
                )

            # Reverse-image pivots: links, not findings (audit Phase 2.5).
            for source, url, title in (
                ("PimEyes", "https://pimeyes.com/en", "Ручная проверка: поиск лиц (нужна загрузка файла вручную)"),
                ("Yandex Images", "https://yandex.com/images/", "Ручная проверка: обратный поиск изображения"),
                ("Google Lens", "https://images.google.com/", "Ручная проверка: обратный поиск изображения"),
            ):
                report.add_record(
                    ScanRecord(
                        source=source,
                        category="Reverse Image Search",
                        url=url,
                        status=RecordStatus.EXTERNAL_LINK,
                        title=title,
                    )
                )

        except UnidentifiedImageError:
            report.error_message = "Не удалось распознать формат изображения."
        except Image.DecompressionBombError as exc:
            logger.warning("Decompression bomb blocked: %s", exc)
            report.error_message = "Изображение отклонено: слишком большое разрешение (защита от decompression bomb)."
        except OSError as exc:
            logger.info("EXIF parsing failed: %s", exc)
            report.error_message = f"Ошибка разбора изображения: {exc}"
        finally:
            Image.MAX_IMAGE_PIXELS = previous_limit

        report.total_scanned = groups_checked
        report.metadata["exif_present"] = exif_found
        report.execution_time_seconds = round(time.time() - started, 2)
        return report
