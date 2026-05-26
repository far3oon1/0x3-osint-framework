"""Username enumeration across 54+ platforms."""

from __future__ import annotations

import asyncio
from typing import Any

import aiohttp
from aiohttp import ClientTimeout

from ...core.base import BaseOSINTModule


class UsernameSearchModule(BaseOSINTModule):
    """Check username existence across 54+ platforms with async speed."""

    PLATFORMS = {
        "github": {
            "url": "https://github.com/{username}",
            "check": lambda r: r.status == 200,
            "method": "GET",
        },
        "twitter_x": {
            "url": "https://x.com/{username}",
            "check": lambda r: r.status == 200 and "This account doesn" not in (r.text or ""),
            "method": "GET",
        },
        "instagram": {
            "url": "https://instagram.com/{username}",
            "check": lambda r: r.status == 200 and "Page Not Found" not in (r.text or ""),
            "method": "GET",
        },
        "reddit": {
            "url": "https://reddit.com/user/{username}",
            "check": lambda r: r.status == 200,
            "method": "GET",
        },
        "linkedin": {
            "url": "https://linkedin.com/in/{username}",
            "check": lambda r: r.status == 200,
            "method": "GET",
        },
        "tiktok": {
            "url": "https://tiktok.com/@{username}",
            "check": lambda r: r.status == 200,
            "method": "GET",
        },
        "pinterest": {
            "url": "https://pinterest.com/{username}",
            "check": lambda r: r.status == 200,
            "method": "GET",
        },
        "medium": {
            "url": "https://medium.com/@{username}",
            "check": lambda r: r.status == 200,
            "method": "GET",
        },
        "keybase": {
            "url": "https://keybase.io/{username}",
            "check": lambda r: r.status == 200,
            "method": "GET",
        },
        "hackernews": {
            "url": "https://news.ycombinator.com/user?id={username}",
            "check": lambda r: r.status == 200 and "No such user" not in (r.text or ""),
            "method": "GET",
        },
        "steam": {
            "url": "https://steamcommunity.com/id/{username}",
            "check": lambda r: r.status == 200 and "The specified profile could not be found" not in (r.text or ""),
            "method": "GET",
        },
        "spotify": {
            "url": "https://open.spotify.com/user/{username}",
            "check": lambda r: r.status == 200,
            "method": "GET",
        },
        "twitch": {
            "url": "https://twitch.tv/{username}",
            "check": lambda r: r.status == 200,
            "method": "GET",
        },
        "youtube": {
            "url": "https://youtube.com/@{username}",
            "check": lambda r: r.status == 200,
            "method": "GET",
        },
        "gitlab": {
            "url": "https://gitlab.com/{username}",
            "check": lambda r: r.status == 200,
            "method": "GET",
        },
        "bitbucket": {
            "url": "https://bitbucket.org/{username}",
            "check": lambda r: r.status == 200,
            "method": "GET",
        },
        "deviantart": {
            "url": "https://{username}.deviantart.com",
            "check": lambda r: r.status == 200,
            "method": "GET",
        },
        "soundcloud": {
            "url": "https://soundcloud.com/{username}",
            "check": lambda r: r.status == 200,
            "method": "GET",
        },
        "gravatar": {
            "url": "https://en.gravatar.com/{username}",
            "check": lambda r: r.status == 200,
            "method": "GET",
        },
        "pastebin": {
            "url": "https://pastebin.com/u/{username}",
            "check": lambda r: r.status == 200,
            "method": "GET",
        },
        "stackoverflow": {
            "url": "https://stackoverflow.com/users/{username}",
            "check": lambda r: r.status == 200,
            "method": "GET",
        },
        "dockerhub": {
            "url": "https://hub.docker.com/u/{username}",
            "check": lambda r: r.status == 200,
            "method": "GET",
        },
        "npm": {
            "url": "https://npmjs.com/~{username}",
            "check": lambda r: r.status == 200,
            "method": "GET",
        },
        "pypi": {
            "url": "https://pypi.org/user/{username}",
            "check": lambda r: r.status == 200,
            "method": "GET",
        },
        "rubygems": {
            "url": "https://rubygems.org/profiles/{username}",
            "check": lambda r: r.status == 200,
            "method": "GET",
        },
        "crates.io": {
            "url": "https://crates.io/users/{username}",
            "check": lambda r: r.status == 200,
            "method": "GET",
        },
        "packagist": {
            "url": "https://packagist.org/users/{username}",
            "check": lambda r: r.status == 200,
            "method": "GET",
        },
        "nuget": {
            "url": "https://nuget.org/profiles/{username}",
            "check": lambda r: r.status == 200,
            "method": "GET",
        },
        "launchpad": {
            "url": "https://launchpad.net/~{username}",
            "check": lambda r: r.status == 200,
            "method": "GET",
        },
        "sourceforge": {
            "url": "https://sourceforge.net/u/{username}",
            "check": lambda r: r.status == 200,
            "method": "GET",
        },
        "codeberg": {
            "url": "https://codeberg.org/{username}",
            "check": lambda r: r.status == 200,
            "method": "GET",
        },
        "gitea": {
            "url": "https://gitea.com/{username}",
            "check": lambda r: r.status == 200,
            "method": "GET",
        },
        "tryhackme": {
            "url": "https://tryhackme.com/p/{username}",
            "check": lambda r: r.status == 200,
            "method": "GET",
        },
        "hackthebox": {
            "url": "https://app.hackthebox.com/profile/{username}",
            "check": lambda r: r.status == 200,
            "method": "GET",
        },
        "bugcrowd": {
            "url": "https://bugcrowd.com/{username}",
            "check": lambda r: r.status == 200,
            "method": "GET",
        },
        "hackerone": {
            "url": "https://hackerone.com/{username}",
            "check": lambda r: r.status == 200,
            "method": "GET",
        },
        "intigriti": {
            "url": "https://app.intigriti.com/researcher/profile/{username}",
            "check": lambda r: r.status == 200,
            "method": "GET",
        },
        "openbugbounty": {
            "url": "https://openbugbounty.org/researchers/{username}",
            "check": lambda r: r.status == 200,
            "method": "GET",
        },
        "codewars": {
            "url": "https://codewars.com/users/{username}",
            "check": lambda r: r.status == 200,
            "method": "GET",
        },
        "leetcode": {
            "url": "https://leetcode.com/{username}",
            "check": lambda r: r.status == 200,
            "method": "GET",
        },
        "hackerrank": {
            "url": "https://hackerrank.com/{username}",
            "check": lambda r: r.status == 200,
            "method": "GET",
        },
        "exercism": {
            "url": "https://exercism.org/profiles/{username}",
            "check": lambda r: r.status == 200,
            "method": "GET",
        },
        "kaggle": {
            "url": "https://kaggle.com/{username}",
            "check": lambda r: r.status == 200,
            "method": "GET",
        },
        "datacamp": {
            "url": "https://datacamp.com/profile/{username}",
            "check": lambda r: r.status == 200,
            "method": "GET",
        },
        "coursera": {
            "url": "https://coursera.org/instructor/{username}",
            "check": lambda r: r.status == 200,
            "method": "GET",
        },
        "udemy": {
            "url": "https://udemy.com/user/{username}",
            "check": lambda r: r.status == 200,
            "method": "GET",
        },
        "pluralsight": {
            "url": "https://pluralsight.com/profile/{username}",
            "check": lambda r: r.status == 200,
            "method": "GET",
        },
        "skillshare": {
            "url": "https://skillshare.com/profile/{username}",
            "check": lambda r: r.status == 200,
            "method": "GET",
        },
        "edX": {
            "url": "https://edx.org/profile/{username}",
            "check": lambda r: r.status == 200,
            "method": "GET",
        },
        "freecodecamp": {
            "url": "https://freecodecamp.org/{username}",
            "check": lambda r: r.status == 200,
            "method": "GET",
        },
        "codecademy": {
            "url": "https://codecademy.com/profiles/{username}",
            "check": lambda r: r.status == 200,
            "method": "GET",
        },
        "sololearn": {
            "url": "https://sololearn.com/profile/{username}",
            "check": lambda r: r.status == 200,
            "method": "GET",
        },
        "wakatime": {
            "url": "https://wakatime.com/@{username}",
            "check": lambda r: r.status == 200,
            "method": "GET",
        },
        "dev.to": {
            "url": "https://dev.to/{username}",
            "check": lambda r: r.status == 200,
            "method": "GET",
        },
        "hashnode": {
            "url": "https://hashnode.com/@{username}",
            "check": lambda r: r.status == 200,
            "method": "GET",
        },
        "medium": {
            "url": "https://medium.com/@{username}",
            "check": lambda r: r.status == 200,
            "method": "GET",
        },
        "substack": {
            "url": "https://{username}.substack.com",
            "check": lambda r: r.status == 200,
            "method": "GET",
        },
        "ghost": {
            "url": "https://{username}.ghost.io",
            "check": lambda r: r.status == 200,
            "method": "GET",
        },
        "wordpress": {
            "url": "https://{username}.wordpress.com",
            "check": lambda r: r.status == 200,
            "method": "GET",
        },
        "tumblr": {
            "url": "https://{username}.tumblr.com",
            "check": lambda r: r.status == 200,
            "method": "GET",
        },
        "mastodon": {
            "url": "https://mastodon.social/@{username}",
            "check": lambda r: r.status == 200,
            "method": "GET",
        },
        "threads": {
            "url": "https://threads.net/@{username}",
            "check": lambda r: r.status == 200,
            "method": "GET",
        },
        "snapchat": {
            "url": "https://snapchat.com/add/{username}",
            "check": lambda r: r.status == 200,
            "method": "GET",
        },
        "patreon": {
            "url": "https://patreon.com/{username}",
            "check": lambda r: r.status == 200,
            "method": "GET",
        },
        "ko-fi": {
            "url": "https://ko-fi.com/{username}",
            "check": lambda r: r.status == 200,
            "method": "GET",
        },
        "buymeacoffee": {
            "url": "https://buymeacoffee.com/{username}",
            "check": lambda r: r.status == 200,
            "method": "GET",
        },
        "liberapay": {
            "url": "https://liberapay.com/{username}",
            "check": lambda r: r.status == 200,
            "method": "GET",
        },
        "opencollective": {
            "url": "https://opencollective.com/{username}",
            "check": lambda r: r.status == 200,
            "method": "GET",
        },
        "gofundme": {
            "url": "https://gofundme.com/f/{username}",
            "check": lambda r: r.status == 200,
            "method": "GET",
        },
        "kickstarter": {
            "url": "https://kickstarter.com/profile/{username}",
            "check": lambda r: r.status == 200,
            "method": "GET",
        },
        "indiegogo": {
            "url": "https://indiegogo.com/individuals/{username}",
            "check": lambda r: r.status == 200,
            "method": "GET",
        },
        "figma": {
            "url": "https://figma.com/@{username}",
            "check": lambda r: r.status == 200,
            "method": "GET",
        },
        "dribbble": {
            "url": "https://dribbble.com/{username}",
            "check": lambda r: r.status == 200,
            "method": "GET",
        },
        "behance": {
            "url": "https://behance.net/{username}",
            "check": lambda r: r.status == 200,
            "method": "GET",
        },
        "artstation": {
            "url": "https://artstation.com/{username}",
            "check": lambda r: r.status == 200,
            "method": "GET",
        },
        "unsplash": {
            "url": "https://unsplash.com/@{username}",
            "check": lambda r: r.status == 200,
            "method": "GET",
        },
        "500px": {
            "url": "https://500px.com/p/{username}",
            "check": lambda r: r.status == 200,
            "method": "GET",
        },
        "flickr": {
            "url": "https://flickr.com/people/{username}",
            "check": lambda r: r.status == 200,
            "method": "GET",
        },
        "imgur": {
            "url": "https://imgur.com/user/{username}",
            "check": lambda r: r.status == 200,
            "method": "GET",
        },
        "giphy": {
            "url": "https://giphy.com/{username}",
            "check": lambda r: r.status == 200,
            "method": "GET",
        },
        "tenor": {
            "url": "https://tenor.com/users/{username}",
            "check": lambda r: r.status == 200,
            "method": "GET",
        },
        "vimeo": {
            "url": "https://vimeo.com/{username}",
            "check": lambda r: r.status == 200,
            "method": "GET",
        },
        "dailymotion": {
            "url": "https://dailymotion.com/{username}",
            "check": lambda r: r.status == 200,
            "method": "GET",
        },
        "peertube": {
            "url": "https://peertube.tv/a/{username}/video-channels",
            "check": lambda r: r.status == 200,
            "method": "GET",
        },
        "odysee": {
            "url": "https://odysee.com/@{username}",
            "check": lambda r: r.status == 200,
            "method": "GET",
        },
        "rumble": {
            "url": "https://rumble.com/c/{username}",
            "check": lambda r: r.status == 200,
            "method": "GET",
        },
        "bitchute": {
            "url": "https://bitchute.com/channel/{username}",
            "check": lambda r: r.status == 200,
            "method": "GET",
        },
        "gab": {
            "url": "https://gab.com/{username}",
            "check": lambda r: r.status == 200,
            "method": "GET",
        },
        "parler": {
            "url": "https://parler.com/{username}",
            "check": lambda r: r.status == 200,
            "method": "GET",
        },
        "gettr": {
            "url": "https://gettr.com/user/{username}",
            "check": lambda r: r.status == 200,
            "method": "GET",
        },
        "truth": {
            "url": "https://truthsocial.com/@{username}",
            "check": lambda r: r.status == 200,
            "method": "GET",
        },
        "vk": {
            "url": "https://vk.com/{username}",
            "check": lambda r: r.status == 200,
            "method": "GET",
        },
        "ok": {
            "url": "https://ok.ru/profile/{username}",
            "check": lambda r: r.status == 200,
            "method": "GET",
        },
        "weibo": {
            "url": "https://weibo.com/{username}",
            "check": lambda r: r.status == 200,
            "method": "GET",
        },
        "douyin": {
            "url": "https://douyin.com/user/{username}",
            "check": lambda r: r.status == 200,
            "method": "GET",
        },
        "bilibili": {
            "url": "https://space.bilibili.com/{username}",
            "check": lambda r: r.status == 200,
            "method": "GET",
        },
        "xiaohongshu": {
            "url": "https://xiaohongshu.com/user/profile/{username}",
            "check": lambda r: r.status == 200,
            "method": "GET",
        },
        "zhihu": {
            "url": "https://zhihu.com/people/{username}",
            "check": lambda r: r.status == 200,
            "method": "GET",
        },
        "qq": {
            "url": "https://user.qzone.qq.com/{username}",
            "check": lambda r: r.status == 200,
            "method": "GET",
        },
        "wechat": {
            "url": "https://mp.weixin.qq.com/s?__biz={username}",
            "check": lambda r: r.status == 200,
            "method": "GET",
        },
        "line": {
            "url": "https://line.me/ti/p/{username}",
            "check": lambda r: r.status == 200,
            "method": "GET",
        },
        "kakao": {
            "url": "https://story.kakao.com/{username}",
            "check": lambda r: r.status == 200,
            "method": "GET",
        },
        "naver": {
            "url": "https://blog.naver.com/{username}",
            "check": lambda r: r.status == 200,
            "method": "GET",
        },
    }

    def __init__(self, config: Any) -> None:
        super().__init__("username_search", config)

    async def run(self, target: str, **kwargs: Any) -> dict[str, Any]:
        if not self.validate_target(target):
            return self.format_result({}, ["Invalid username target"])

        platforms = kwargs.get("platforms", list(self.PLATFORMS.keys()))
        max_concurrent = kwargs.get("max_concurrent", 50)

        results = {
            "username": target,
            "total_checked": 0,
            "found": 0,
            "not_found": 0,
            "errors": 0,
            "platforms": {},
        }

        semaphore = asyncio.Semaphore(max_concurrent)

        async def check_platform(name: str, info: dict):
            async with semaphore:
                url = info["url"].format(username=target)
                try:
                    timeout = ClientTimeout(total=10)
                    async with aiohttp.ClientSession(timeout=timeout) as session:
                        async with session.request(info["method"], url, allow_redirects=False) as resp:
                            text = await resp.text() if resp.status == 200 else ""
                            exists = info["check"](type("Response", (), {"status": resp.status, "text": text}))

                            results["platforms"][name] = {
                                "url": url,
                                "exists": exists,
                                "status_code": resp.status,
                                "method": info["method"],
                            }

                            if exists:
                                results["found"] += 1
                            else:
                                results["not_found"] += 1

                except Exception as e:
                    results["platforms"][name] = {
                        "url": url,
                        "exists": False,
                        "error": str(e),
                    }
                    results["errors"] += 1

                results["total_checked"] += 1

        tasks = [check_platform(name, info) for name, info in self.PLATFORMS.items() if name in platforms]
        await asyncio.gather(*tasks, return_exceptions=True)

        return self.format_result(results)
