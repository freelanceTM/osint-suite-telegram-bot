import io
import time
from typing import Optional, Dict, Any
from PIL import Image, ExifTags
from core.models import ScanReport, ScanRecord, RecordStatus, TargetType


class ExifScanner:
    @staticmethod
    def _convert_to_degrees(value):
        """Helper function to convert the GPS coordinates stored in the EXIF to degrees in float format"""
        try:
            d = float(value[0])
            m = float(value[1])
            s = float(value[2])
            return d + (m / 60.0) + (s / 3600.0)
        except Exception:
            return 0.0

    @classmethod
    def extract_exif(cls, image_bytes: bytes, filename: str = "image.jpg") -> ScanReport:
        start_time = time.time()
        report = ScanReport(
            scan_id=f"exif_{int(start_time)}",
            target=filename,
            target_type=TargetType.EXIF,
            module_name="ExifTool & Image Intelligence (PimEyes/GPS)",
            total_scanned=8
        )

        try:
            image = Image.open(io.BytesIO(image_bytes))
            raw_exif = image.getexif()

            metadata = {
                "format": image.format,
                "mode": image.mode,
                "dimensions": f"{image.width}x{image.height}",
                "size_kb": round(len(image_bytes) / 1024, 2)
            }

            # Basic image info record
            report.add_record(ScanRecord(
                source="Базовые свойства файла",
                category="Image Specs",
                status=RecordStatus.FOUND,
                title=f"Формат: {image.format} | Разрешение: {image.width}x{image.height} px ({metadata['size_kb']} KB)",
                details=metadata
            ))

            exif_dict = {}
            gps_info = {}

            if raw_exif:
                for tag_id, value in raw_exif.items():
                    tag = ExifTags.TAGS.get(tag_id, tag_id)
                    # Handle GPS IFD
                    if tag == "GPSInfo":
                        for t in value:
                            sub_tag = ExifTags.GPSTAGS.get(t, t)
                            gps_info[sub_tag] = value[t]
                    else:
                        # Clean value if string or numbers
                        if isinstance(value, (str, int, float)):
                            exif_dict[str(tag)] = value
                        elif isinstance(value, bytes):
                            exif_dict[str(tag)] = value.decode('utf-8', errors='ignore')

                # Camera & Hardware info
                camera_make = exif_dict.get("Make", "")
                camera_model = exif_dict.get("Model", "")
                software = exif_dict.get("Software", "")
                datetime_taken = exif_dict.get("DateTime", exif_dict.get("DateTimeOriginal", ""))

                if camera_make or camera_model:
                    report.add_record(ScanRecord(
                        source="Оборудование и Камера",
                        category="Device Metadata",
                        status=RecordStatus.FOUND,
                        title=f"Устройство: {camera_make} {camera_model}".strip(),
                        details={
                            "make": camera_make,
                            "model": camera_model,
                            "software": software,
                            "datetime": datetime_taken
                        }
                    ))

                if datetime_taken:
                    report.add_record(ScanRecord(
                        source="Временные метки (Timestamp)",
                        category="Timeline",
                        status=RecordStatus.FOUND,
                        title=f"Дата и время съемки: {datetime_taken}",
                        details={"date_time_original": datetime_taken}
                    ))

                if software:
                    report.add_record(ScanRecord(
                        source="Программное обеспечение (Редактор)",
                        category="Software",
                        status=RecordStatus.FOUND,
                        title=f"Редактор / ОС: {software}",
                        details={"software": software}
                    ))

                # GPS Coordinates decoding
                if gps_info:
                    lat_ref = gps_info.get("GPSLatitudeRef", "N")
                    lat_val = gps_info.get("GPSLatitude")
                    lon_ref = gps_info.get("GPSLongitudeRef", "E")
                    lon_val = gps_info.get("GPSLongitude")

                    if lat_val and lon_val:
                        lat = cls._convert_to_degrees(lat_val)
                        if lat_ref != "N":
                            lat = -lat
                        
                        lon = cls._convert_to_degrees(lon_val)
                        if lon_ref != "E":
                            lon = -lon

                        maps_url = f"https://www.google.com/maps?q={lat},{lon}"
                        osm_url = f"https://www.openstreetmap.org/?mlat={lat}&mlon={lon}#map=16/{lat}/{lon}"

                        report.add_record(ScanRecord(
                            source="GPS Геолокация (Координаты снимка)",
                            category="Geolocation",
                            url=maps_url,
                            status=RecordStatus.FOUND,
                            title=f"📍 Координаты: {lat:.6f}, {lon:.6f}",
                            details={
                                "latitude": lat,
                                "longitude": lon,
                                "google_maps": maps_url,
                                "openstreetmap": osm_url
                            }
                        ))

            # 4. Reverse Image & Face Search Links (PimEyes, Yandex, Google)
            report.add_record(ScanRecord(
                source="PimEyes (AI Face Search)",
                category="Face Recognition",
                url="https://pimeyes.com/en",
                status=RecordStatus.FOUND,
                title="PimEyes — поиск похожих лиц и профилей в сети"
            ))

            report.add_record(ScanRecord(
                source="Yandex Visual Search (Поиск по картинке)",
                category="Reverse Image Search",
                url="https://yandex.com/images/search?rpt=imageview",
                status=RecordStatus.FOUND,
                title="Яндекс.Картинки — глубокий поиск лиц и объектов в СНГ"
            ))

            report.add_record(ScanRecord(
                source="Google Lens / Images",
                category="Reverse Image Search",
                url="https://images.google.com/",
                status=RecordStatus.FOUND,
                title="Google Images & Lens — глобальный визуальный поиск"
            ))

        except Exception as e:
            report.error_message = f"Ошибка разбора EXIF метаданных: {str(e)}"

        report.execution_time_seconds = round(time.time() - start_time, 2)
        return report
