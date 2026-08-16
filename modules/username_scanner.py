import asyncio
import json
import os
import re
import shlex
import tempfile
import time
import aiohttp
from typing import Optional, Callable
from core.models import ScanReport, ScanRecord, RecordStatus, TargetType

# Major high-value OSINT signatures for fast asynchronous verification
FAST_SITES = [
    {"name": "GitHub", "cat": "Dev / Code", "url": "https://github.com/{}", "check_url": "https://api.github.com/users/{}", "type": "status_200"},
    {"name": "Telegram", "cat": "Messenger", "url": "https://t.me/{}", "check_url": "https://t.me/{}", "type": "tg_check"},
    {"name": "Reddit", "cat": "Social", "url": "https://www.reddit.com/user/{}", "check_url": "https://www.reddit.com/user/{}/about.json", "type": "status_200"},
    {"name": "Twitter / X", "cat": "Social", "url": "https://x.com/{}", "check_url": "https://x.com/{}", "type": "status_200"},
    {"name": "TikTok", "cat": "Video", "url": "https://www.tiktok.com/@{}", "check_url": "https://www.tiktok.com/@{}", "type": "status_200"},
    {"name": "Pinterest", "cat": "Social", "url": "https://www.pinterest.com/{}/", "check_url": "https://www.pinterest.com/{}/", "type": "status_200"},
    {"name": "Steam", "cat": "Gaming", "url": "https://steamcommunity.com/id/{}", "check_url": "https://steamcommunity.com/id/{}", "type": "steam_check"},
    {"name": "Twitch", "cat": "Streaming", "url": "https://www.twitch.tv/{}", "check_url": "https://www.twitch.tv/{}", "type": "status_200"},
    {"name": "GitLab", "cat": "Dev / Code", "url": "https://gitlab.com/{}", "check_url": "https://gitlab.com/api/v4/users?username={}", "type": "gitlab_api"},
    {"name": "DockerHub", "cat": "Dev / Code", "url": "https://hub.docker.com/u/{}", "check_url": "https://hub.docker.com/v2/users/{}/", "type": "status_200"},
    {"name": "Medium", "cat": "Blogging", "url": "https://medium.com/@{}", "check_url": "https://medium.com/@{}", "type": "status_200"},
    {"name": "Dev.to", "cat": "Dev / Code", "url": "https://dev.to/{}", "check_url": "https://dev.to/api/users/by_username?url={}", "type": "status_200"},
    {"name": "Spotify", "cat": "Music", "url": "https://open.spotify.com/user/{}", "check_url": "https://open.spotify.com/user/{}", "type": "status_200"},
    {"name": "SoundCloud", "cat": "Music", "url": "https://soundcloud.com/{}", "check_url": "https://soundcloud.com/{}", "type": "status_200"},
    {"name": "Chess.com", "cat": "Gaming", "url": "https://www.chess.com/member/{}", "check_url": "https://api.chess.com/pub/player/{}", "type": "status_200"},
    {"name": "VKontakte", "cat": "Social (RU)", "url": "https://vk.com/{}", "check_url": "https://vk.com/{}", "type": "vk_check"},
    {"name": "Habr", "cat": "IT / Tech (RU)", "url": "https://habr.com/ru/users/{}/", "check_url": "https://habr.com/ru/users/{}/", "type": "status_200"},
    {"name": "Patreon", "cat": "Funding", "url": "https://www.patreon.com/{}", "check_url": "https://www.patreon.com/{}", "type": "status_200"},
    {"name": "BuyMeACoffee", "cat": "Funding", "url": "https://www.buymeacoffee.com/{}", "check_url": "https://www.buymeacoffee.com/{}", "type": "status_200"},
    {"name": "Linktree", "cat": "Bio / Links", "url": "https://linktr.ee/{}", "check_url": "https://linktr.ee/{}", "type": "status_200"},
    {"name": "Keybase", "cat": "Crypto / Identity", "url": "https://keybase.io/{}", "check_url": "https://keybase.io/_/api/1.0/user/lookup.json?usernames={}", "type": "keybase_check"},
    {"name": "HackerNews", "cat": "IT / News", "url": "https://news.ycombinator.com/user?id={}", "check_url": "https://hacker-news.firebaseio.com/v0/user/{}.json", "type": "not_null_json"},
    {"name": "Disqus", "cat": "Comments", "url": "https://disqus.com/by/{}/", "check_url": "https://disqus.com/by/{}/", "type": "status_200"},
    {"name": "Vimeo", "cat": "Video", "url": "https://vimeo.com/{}", "check_url": "https://vimeo.com/{}", "type": "status_200"},
    {"name": "Dribbble", "cat": "Design", "url": "https://dribbble.com/{}", "check_url": "https://dribbble.com/{}", "type": "status_200"},
    {"name": "Behance", "cat": "Design", "url": "https://www.behance.net/{}", "check_url": "https://www.behance.net/{}", "type": "status_200"},
    {"name": "Pastebin", "cat": "Paste / Code", "url": "https://pastebin.com/u/{}", "check_url": "https://pastebin.com/u/{}", "type": "status_200"},
    {"name": "Codeforces", "cat": "Competitive Coding", "url": "https://codeforces.com/profile/{}", "check_url": "https://codeforces.com/api/user.info?handles={}", "type": "codeforces_check"},
    {"name": "LeetCode", "cat": "Competitive Coding", "url": "https://leetcode.com/u/{}/", "check_url": "https://leetcode.com/u/{}/", "type": "status_200"},
    {"name": "Replit", "cat": "Dev / Cloud", "url": "https://replit.com/@{}", "check_url": "https://replit.com/@{}", "type": "status_200"},
]

HEADERS = {
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    "Accept-Language": "en-US,en;q=0.9",
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,application/json,*/*;q=0.8"
}


class UsernameScanner:
    @staticmethod
    def clean_username(username: str) -> str:
        return re.sub(r'[^a-zA-Z0-9._-]', '', username.strip())

    @classmethod
    async def scan_fast(cls, username: str, progress_cb: Optional[Callable[[int, int], None]] = None) -> ScanReport:
        """
        Ultra-fast asynchronous scanner checking top high-value services concurrently in 2-4 seconds.
        """
        cleaned = cls.clean_username(username)
        start_time = time.time()
        report = ScanReport(
            scan_id=f"usr_fast_{int(start_time)}",
            target=cleaned,
            target_type=TargetType.USERNAME,
            module_name="Fast Async Username Scanner (Top Sites)",
            total_scanned=len(FAST_SITES)
        )

        semaphore = asyncio.Semaphore(15)
        completed_count = 0

        async with aiohttp.ClientSession(headers=HEADERS, timeout=aiohttp.ClientTimeout(total=6.0)) as session:
            async def check_site(site: dict):
                nonlocal completed_count
                site_url = site["url"].format(cleaned)
                check_url = site["check_url"].format(cleaned)
                site_type = site.get("type", "status_200")
                
                async with semaphore:
                    try:
                        req_start = time.time()
                        async with session.get(check_url, allow_redirects=True) as resp:
                            req_time = (time.time() - req_start) * 1000
                            body = await resp.text(errors="ignore")
                            status_code = resp.status
                            
                            is_found = False
                            details = {}

                            if site_type == "status_200":
                                if status_code == 200:
                                    is_found = True
                            elif site_type == "tg_check":
                                # Telegram t.me page check
                                if status_code == 200 and "tgme_page_extra" in body and not "If you have Telegram, you can contact" in body and not "tgme_page_action" in body:
                                    is_found = True
                                elif status_code == 200 and ("tgme_page_title" in body or "extra" in body):
                                    if "tgme_page_description" in body or "tgme_action_button_new" in body:
                                        is_found = True
                            elif site_type == "steam_check":
                                if status_code == 200 and "The specified profile could not be found" not in body:
                                    is_found = True
                            elif site_type == "vk_check":
                                if status_code == 200 and "Страница удалена" not in body and "Page not found" not in body:
                                    is_found = True
                            elif site_type == "gitlab_api":
                                if status_code == 200:
                                    try:
                                        data = json.loads(body)
                                        if isinstance(data, list) and len(data) > 0:
                                            is_found = True
                                            details["name"] = data[0].get("name")
                                    except:
                                        pass
                            elif site_type == "keybase_check":
                                if status_code == 200:
                                    try:
                                        data = json.loads(body)
                                        if data.get("status", {}).get("code") == 0 and data.get("them", [None])[0]:
                                            is_found = True
                                    except:
                                        pass
                            elif site_type == "codeforces_check":
                                if status_code == 200 and '"status":"OK"' in body:
                                    is_found = True
                            elif site_type == "not_null_json":
                                if status_code == 200 and body.strip() != "null" and len(body.strip()) > 2:
                                    is_found = True

                            if is_found:
                                record = ScanRecord(
                                    source=site["name"],
                                    category=site["cat"],
                                    url=site_url,
                                    status=RecordStatus.FOUND,
                                    http_status=status_code,
                                    response_time_ms=round(req_time, 1),
                                    details=details
                                )
                                report.add_record(record)

                    except Exception as e:
                        pass
                    finally:
                        completed_count += 1
                        if progress_cb:
                            progress_cb(completed_count, len(FAST_SITES))

            tasks = [check_site(site) for site in FAST_SITES]
            await asyncio.gather(*tasks, return_exceptions=True)

        report.execution_time_seconds = round(time.time() - start_time, 2)
        return report

    @classmethod
    async def scan_sherlock(cls, username: str) -> ScanReport:
        """
        Deep Sherlock scan across 400+ social and web platforms using Sherlock CLI.
        """
        cleaned = cls.clean_username(username)
        start_time = time.time()
        report = ScanReport(
            scan_id=f"usr_sher_{int(start_time)}",
            target=cleaned,
            target_type=TargetType.USERNAME,
            module_name="Sherlock Deep Scanner (400+ Sites)",
            total_scanned=400
        )

        with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tmp_file:
            tmp_json_path = tmp_file.name

        try:
            # Run sherlock CLI
            cmd = f"sherlock {shlex.quote(cleaned)} --json {shlex.quote(tmp_json_path)} --timeout 4 --print-found --no-color"
            proc = await asyncio.create_subprocess_shell(
                cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )

            try:
                stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=120.0)
            except asyncio.TimeoutError:
                proc.kill()
                report.error_message = "Таймаут сканирования Sherlock (превышено 120 сек)"
                report.execution_time_seconds = round(time.time() - start_time, 2)
                return report

            if os.path.exists(tmp_json_path) and os.path.getsize(tmp_json_path) > 0:
                try:
                    with open(tmp_json_path, "r", encoding="utf-8") as f:
                        data = json.load(f)
                    
                    report.total_scanned = len(data)
                    for site_name, site_data in data.items():
                        if isinstance(site_data, dict) and site_data.get("status") == "CLAIMED":
                            record = ScanRecord(
                                source=site_name,
                                category="Web / Social",
                                url=site_data.get("url_user"),
                                status=RecordStatus.FOUND,
                                response_time_ms=site_data.get("response_time_ms")
                            )
                            report.add_record(record)
                except Exception as e:
                    report.error_message = f"Ошибка разбора JSON Sherlock: {str(e)}"
            else:
                # Fallback to fast scan if Sherlock failed or produced no output
                fast_report = await cls.scan_fast(cleaned)
                fast_report.module_name = "Sherlock Fallback (Fast Async Engine)"
                return fast_report

        except Exception as e:
            report.error_message = f"Ошибка запуска Sherlock: {str(e)}"
        finally:
            if os.path.exists(tmp_json_path):
                os.remove(tmp_json_path)

        report.execution_time_seconds = round(time.time() - start_time, 2)
        return report
