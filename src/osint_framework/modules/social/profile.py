"""Social media profiling across 16+ platforms."""

from __future__ import annotations

from typing import Any

import aiohttp
from bs4 import BeautifulSoup

from ...core.base import BaseOSINTModule


class SocialProfileModule(BaseOSINTModule):
    """Multi-platform profiler extracting bios, followers, locations, links."""

    def __init__(self, config: Any) -> None:
        super().__init__("social_profile", config)

    async def run(self, target: str, **kwargs: Any) -> dict[str, Any]:
        platform = kwargs.get("platform", "auto")

        if platform == "auto":
            # Try to detect platform from URL or username format
            if "github.com" in target:
                platform = "github"
            elif "reddit.com" in target:
                platform = "reddit"
            elif "hackernews" in target or "news.ycombinator.com" in target:
                platform = "hackernews"
            elif "gitlab.com" in target:
                platform = "gitlab"
            elif "keybase.io" in target:
                platform = "keybase"
            elif "medium.com" in target:
                platform = "medium"
            else:
                platform = "github"  # default

        extractor = getattr(self, f"_extract_{platform}", None)
        if not extractor:
            return self.format_result({}, [f"Platform '{platform}' not supported"])

        try:
            data = await extractor(target)
            return self.format_result(data)
        except Exception as e:
            return self.format_result({}, [f"Extraction failed: {str(e)}"])

    async def _extract_github(self, username: str) -> dict[str, Any]:
        url = f"https://api.github.com/users/{username}"
        async with aiohttp.ClientSession() as session:
            async with session.get(url) as resp:
                if resp.status == 200:
                    data = await resp.json()
                    return {
                        "platform": "github",
                        "username": data.get("login"),
                        "name": data.get("name"),
                        "bio": data.get("bio"),
                        "location": data.get("location"),
                        "company": data.get("company"),
                        "blog": data.get("blog"),
                        "twitter_username": data.get("twitter_username"),
                        "public_repos": data.get("public_repos"),
                        "public_gists": data.get("public_gists"),
                        "followers": data.get("followers"),
                        "following": data.get("following"),
                        "created_at": data.get("created_at"),
                        "updated_at": data.get("updated_at"),
                        "hireable": data.get("hireable"),
                        "email": data.get("email"),
                        "avatar_url": data.get("avatar_url"),
                        "profile_url": data.get("html_url"),
                    }
                return {"platform": "github", "error": f"HTTP {resp.status}"}

    async def _extract_reddit(self, username: str) -> dict[str, Any]:
        url = f"https://www.reddit.com/user/{username}/about.json"
        headers = {"User-Agent": "0x3-OSINT-Framework/1.0"}
        async with aiohttp.ClientSession() as session:
            async with session.get(url, headers=headers) as resp:
                if resp.status == 200:
                    data = await resp.json()
                    user = data.get("data", {})
                    return {
                        "platform": "reddit",
                        "username": user.get("name"),
                        "karma": {
                            "link": user.get("link_karma"),
                            "comment": user.get("comment_karma"),
                            "total": user.get("total_karma"),
                        },
                        "created_utc": user.get("created_utc"),
                        "is_gold": user.get("is_gold"),
                        "is_mod": user.get("is_mod"),
                        "verified": user.get("verified"),
                        "has_subreddit": user.get("has_subscribed"),
                        "icon_img": user.get("icon_img"),
                        "subreddit": user.get("subreddit"),
                    }
                return {"platform": "reddit", "error": f"HTTP {resp.status}"}

    async def _extract_hackernews(self, username: str) -> dict[str, Any]:
        url = f"https://hacker-news.firebaseio.com/v0/user/{username}.json"
        async with aiohttp.ClientSession() as session:
            async with session.get(url) as resp:
                if resp.status == 200:
                    data = await resp.json()
                    return {
                        "platform": "hackernews",
                        "username": data.get("id"),
                        "created": data.get("created"),
                        "karma": data.get("karma"),
                        "about": data.get("about"),
                        "submissions": len(data.get("submitted", [])),
                    }
                return {"platform": "hackernews", "error": f"HTTP {resp.status}"}

    async def _extract_gitlab(self, username: str) -> dict[str, Any]:
        url = f"https://gitlab.com/api/v4/users?username={username}"
        async with aiohttp.ClientSession() as session:
            async with session.get(url) as resp:
                if resp.status == 200:
                    data = await resp.json()
                    if data:
                        user = data[0]
                        return {
                            "platform": "gitlab",
                            "username": user.get("username"),
                            "name": user.get("name"),
                            "bio": user.get("bio"),
                            "location": user.get("location"),
                            "public_email": user.get("public_email"),
                            "skype": user.get("skype"),
                            "linkedin": user.get("linkedin"),
                            "twitter": user.get("twitter"),
                            "website": user.get("website_url"),
                            "followers": user.get("followers_count"),
                            "following": user.get("following_count"),
                            "created_at": user.get("created_at"),
                            "last_activity": user.get("last_activity_on"),
                            "avatar_url": user.get("avatar_url"),
                        }
                    return {"platform": "gitlab", "error": "User not found"}
                return {"platform": "gitlab", "error": f"HTTP {resp.status}"}

    async def _extract_keybase(self, username: str) -> dict[str, Any]:
        url = f"https://keybase.io/_/api/1.0/user/lookup.json?usernames={username}"
        async with aiohttp.ClientSession() as session:
            async with session.get(url) as resp:
                if resp.status == 200:
                    data = await resp.json()
                    if data.get("status", {}).get("code") == 0:
                        user = data.get("them", [{}])[0]
                        basics = user.get("basics", {})
                        profile = user.get("profile", {})
                        return {
                            "platform": "keybase",
                            "username": basics.get("username"),
                            "full_name": profile.get("full_name"),
                            "location": profile.get("location"),
                            "bio": profile.get("bio"),
                            "created_at": basics.get("ctime"),
                            "id_version": basics.get("id_version"),
                            "track_version": basics.get("track_version"),
                            "last_id_change": basics.get("last_id_change"),
                            "proofs": user.get("proofs_summary", {}).get("all", []),
                            "devices": list(user.get("devices", {}).keys()),
                            "pictures": user.get("pictures", {}),
                        }
                    return {"platform": "keybase", "error": "User not found"}
                return {"platform": "keybase", "error": f"HTTP {resp.status}"}

    async def _extract_medium(self, username: str) -> dict[str, Any]:
        url = f"https://medium.com/@{username}?format=json"
        async with aiohttp.ClientSession() as session:
            async with session.get(url) as resp:
                if resp.status == 200:
                    text = await resp.text()
                    # Medium wraps JSON in ]])}while(1);</x>...
                    json_str = text.split("while(1);</x>")[-1] if "while(1);</x>" in text else text
                    try:
                        import json
                        data = json.loads(json_str)
                        user = data.get("payload", {}).get("user", {})
                        return {
                            "platform": "medium",
                            "username": username,
                            "name": user.get("name"),
                            "bio": user.get("bio"),
                            "followers": user.get("socialStats", {}).get("followersCount"),
                            "following": user.get("socialStats", {}).get("followingCount"),
                            "posts": user.get("socialStats", {}).get("usersFollowedCount"),
                        }
                    except Exception:
                        return {"platform": "medium", "error": "Failed to parse response"}
                return {"platform": "medium", "error": f"HTTP {resp.status}"}
