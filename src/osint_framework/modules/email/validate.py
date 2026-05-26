"""Email validation and verification module."""

from __future__ import annotations

import asyncio
import re
import smtplib
import socket
from typing import Any

import dns.resolver
from email_validator import EmailNotValidError, validate_email

from ...core.base import BaseOSINTModule


class EmailValidateModule(BaseOSINTModule):
    """Validate email format, MX records, SMTP verification, and disposable detection."""

    DISPOSABLE_PROVIDERS = {
        "10minutemail.com", "temp-mail.org", "guerrillamail.com", "mailinator.com",
        "throwawaymail.com", "yopmail.com", "sharklasers.com", "getairmail.com",
        "burnermail.io", "tempmailaddress.com", "fakeinbox.com", "getnada.com",
        "mailnesia.com", "trashmail.com", "mytrashmail.com", "mailcatch.com",
        "spamgourmet.com", "boun.cr", "dispostable.com", "maildrop.cc",
        "harakirimail.com", "mailnesia.com", "mailinator2.com", "spam4.me",
        "trbvm.com", "wegwerfmail.de", "wegwerfmail.net", "wegwerfmail.org",
        "jetable.org", "nospam.ze.tc", "nomail.xl.cx", "mymail-in.net",
        "mailmetrash.com", "tempinbox.com", "shitmail.me", "mailfa.tk",
        "mailforspam.com", "mailtothis.com", "mailtothis.com", "spambog.com",
        "spambog.de", "spambog.ru", "discardmail.com", "discardmail.de",
        "bloatbox.com", "brefmail.com", "bsnow.net", "bugmenot.com",
        "casualdx.com", "chogmail.com", "cool.fr.nf", "correo.blogos.net",
        "cosmorph.com", "courriel.fr.nf", "courrieltemporaire.com", "cust.in",
        "dacoolest.com", "dandikmail.com", "deadaddress.com", "despam.it",
        "devnullmail.com", "dfgh.net", "digitalsanctuary.com", "dodgeit.com",
        "dodgit.com", "dodgit.org", "dontreg.com", "dontsendmespam.de",
        "dump-email.info", "dumpandjunk.com", "dumpmail.de", "dumpyemail.com",
        "e4ward.com", "email60.com", "emaildienst.de", "emailias.com",
        "emailigo.de", "emailinfive.com", "emailmiser.com", "emailsensei.com",
        "emailtemporanea.com", "emailtemporanea.net", "emailtemporar.ro",
        "emailthe.net", "emailtmp.com", "emailwarden.com", "emailx.at.hm",
        "ephemail.net", "ero-tube.org", "etranquil.com", "etranquil.net",
        "etranquil.org", "explodemail.com", "fakeinbox.com", "fakeinformation.com",
        "fastacura.com", "fastchevy.com", "fastchrysler.com", "fastkawasaki.com",
        "fastmazda.com", "fastmitsubishi.com", "fastnissan.com", "fastsubaru.com",
        "fastsuzuki.com", "fasttoyota.com", "fastyamaha.com", "filzmail.com",
        "fizmail.com", "fr33mail.info", "frapmail.com", "front14.org",
        "fux0ringduh.com", "garliclife.com", "get1mail.com", "get2mail.fr",
        "getairmail.com", "getonemail.com", "getonemail.net", "ghosttexter.de",
        "girlsundertheinfluence.com", "gishpuppy.com", "gowikibooks.com",
        "gowikicampus.com", "gowikicars.com", "gowikifilms.com", "gowikigames.com",
        "gowikimusic.com", "gowikimusic.com", "gowikinetwork.com", "gowikitravel.com",
        "gowikitv.com", "great-host.in", "gsrv.co.uk", "guerillamail.com",
        "guerillamail.net", "guerillamail.org", "guerrillamail.biz",
        "guerrillamail.com", "guerrillamail.de", "guerrillamail.net",
        "guerrillamail.org", "guerrillamailblock.com", "gustr.com", "h.mintemail.com",
        "h8s.org", "haltospam.com", "hat-geld.de", "herp.in", "hidemail.de",
        "hidzz.com", "hmamail.com", "hopemail.biz", "ieatspam.eu", "ieatspam.info",
        "ihateyoualot.info", "iheartspam.org", "ikbenspamvrij.nl", "imails.info",
        "inbox.si", "inbox2.info", "inboxalias.com", "inboxclean.com",
        "inboxclean.org", "incognitomail.com", "incognitomail.net",
        "incognitomail.org", "insorg-mail.info", "ip6.li", "irish2me.com",
        "iwi.net", "jetable.com", "jetable.fr.nf", "jetable.net", "jetable.org",
        "jnxjn.com", "junk1e.com", "kasmail.com", "kaspop.com", "keepmymail.com",
        "killmail.com", "killmail.net", "kir.ch.tc", "klassmaster.com",
        "klassmaster.net", "klzlk.com", "kulturbetrieb.info", "kurzepost.de",
        "lawlita.com", "letthemeatspam.com", "lhsdv.com", "lifebyfood.com",
        "link2mail.net", "litedrop.com", "lol.ovpn.to", "lolfreak.net",
        "lookugly.com", "lopl.co.cc", "lortemail.dk", "lr78.com", "m4ilweb.info",
        "maboard.com", "mail-temporaire.com", "mail-temporaire.fr", "mail.by",
        "mail.mezimages.net", "mail.zp.ua", "mail1a.de", "mail21.cc", "mail2rss.org",
        "mail333.com", "mail4trash.com", "mailbidon.com", "mailbiz.biz",
        "mailblocks.com", "mailbucket.org", "mailcat.biz", "mailcatch.com",
        "mailde.de", "mailde.info", "maildrop.cc", "maileater.com", "mailexpire.com",
        "mailfa.tk", "mailforspam.com", "mailfreeonline.com", "mailguard.me",
        "mailin8r.com", "mailinater.com", "mailinator.com", "mailinator.net",
        "mailinator2.com", "mailincubator.com", "mailismagic.com", "mailme.lv",
        "mailme24.com", "mailmetrash.com", "mailmoat.com", "mailnator.com",
        "mailnesia.com", "mailnull.com", "mailorg.org", "mailpickle.com",
        "mailrock.biz", "mailscrap.com", "mailshell.com", "mailsiphon.com",
        "mailtemp.info", "mailtothis.com", "mailtrash.net", "mailtv.net",
        "mailtv.tv", "mailzilla.com", "makemetheking.com", "manybrain.com",
        "mbx.cc", "mega.zik.dj", "meinspamschutz.de", "meltmail.com",
        "messagebeamer.de", "mierdamail.com", "mintemail.com", "moncourrier.fr.nf",
        "monemail.fr.nf", "monmail.fr.nf", "msa.minsmail.com", "mt2009.com",
        "mt2014.com", "mycleaninbox.net", "mypartyclip.de", "myphantomemail.com",
        "myspaceinc.com", "myspaceinc.net", "myspaceinc.org", "myspacepimpedup.com",
        "myspamless.com", "mytrashmail.com", "neomailbox.com", "nepwk.com",
        "nervmich.net", "nervtmich.net", "netmails.com", "netmails.net",
        "netzidiot.de", "neverbox.com", "nice-4u.com", "nmail.cf", "no-spam.ws",
        "noblepioneer.com", "nomail.pw", "nomail.xl.cx", "nomail2me.com",
        "nomorespamemails.com", "nospam.ze.tc", "nospam4.us", "nospamfor.us",
        "nospammail.net", "nospamthanks.info", "notmailinator.com", "nowmymail.com",
        "nurfuerspam.de", "nus.edu.sg", "nwldx.com", "objectmail.com", "obobbo.com",
        "oneoffemail.com", "onewaymail.com", "online.ms", "oopi.org", "opayq.com",
        "otherinbox.com", "ovpn.to", "owlpic.com", "pancakemail.com", "pcusers.otherinbox.com",
        "pepbot.com", "pfui.ru", "pimpedupmyspace.com", "pjjkp.com", "plexolan.de",
        "politikerclub.de", "poofy.org", "pookmail.com", "privacy.net",
        "privatdemail.net", "proxymail.eu", "prtnx.com", "punkass.com",
        "putthisinyourspamdatabase.com", "quickinbox.com", "rcpt.at",
        "reallymymail.com", "realtyalerts.ca", "recode.me", "recursor.net",
        "regbypass.com", "regbypass.comsafe-mail.net", "rejectmail.com",
        "rhyta.com", "rklips.com", "rmqkr.net", "rootfest.net", "rppkn.com",
        "rtrtr.com", "s0ny.net", "safe-mail.net", "safersignup.de", "safetymail.info",
        "safetypost.de", "sandelf.de", "saynotospams.com", "schafmail.de",
        "schrott-email.de", "secretemail.de", "secure-mail.biz", "secure-mail.cc",
        "selfdestructingmail.com", "selfdestructingmail.org", "sendspamhere.com",
        "sharklasers.com", "shiftmail.com", "shitmail.me", "shitmail.org",
        "shotmail.ru", "sibmail.com", "skeefmail.com", "slapsfromlastnight.com",
        "slaskpost.se", "slopsbox.com", "smashmail.de", "smellfear.com",
        "snakemail.com", "sneakemail.com", "snkmail.com", "sofimail.com",
        "sofort-mail.de", "sogetthis.com", "solvemail.info", "soodonims.com",
        "spam.la", "spam.su", "spam4.me", "spamail.de", "spamarrest.com",
        "spamavert.com", "spambob.com", "spambob.net", "spambob.org",
        "spambog.com", "spambog.de", "spambog.ru", "spambox.info", "spambox.irish2me.com",
        "spambox.us", "spamcannon.com", "spamcannon.net", "spamcon.org",
        "spamcorptastic.com", "spamcowboy.com", "spamcowboy.net", "spamcowboy.org",
        "spamday.com", "spamex.com", "spamfree24.com", "spamfree24.de",
        "spamfree24.eu", "spamfree24.info", "spamfree24.net", "spamfree24.org",
        "spamgourmet.com", "spamgourmet.net", "spamgourmet.org", "spamherelots.com",
        "spamhereplease.com", "spamhole.com", "spamify.com", "spaminator.de",
        "spamkill.info", "spaml.com", "spaml.de", "spammotel.com", "spamobox.com",
        "spamoff.de", "spamslicer.com", "spamspot.com", "spamstack.net",
        "spamthis.co.uk", "spamthisplease.com", "spamtrail.com", "spamtroll.net",
        "speed.1s.fr", "spoofmail.de", "stuffmail.de", "super-auswahl.de",
        "supergreatmail.com", "supermailer.jp", "superrito.com", "superstachel.de",
        "suremail.info", "tagyourself.com", "teewars.org", "teleworm.com",
        "teleworm.us", "temp-mail.com", "temp-mail.de", "temp-mail.org",
        "temp-mail.ru", "tempail.com", "tempalias.com", "tempe-mail.com",
        "tempemail.biz", "tempemail.co.za", "tempemail.com", "tempemail.net",
        "tempinbox.co.uk", "tempinbox.com", "tempmail.it", "tempmail2.com",
        "tempmaildemo.com", "tempmailer.com", "tempmailer.de", "tempomail.fr",
        "temporarily.de", "temporarioemail.com.br", "temporaryemail.net",
        "temporaryemail.us", "temporaryforwarding.com", "temporaryinbox.com",
        "thanksnospam.info", "thc.st", "thelimestones.com", "thisisnotmyrealemail.com",
        "thismail.ru", "throwawayemailaddress.com", "tilien.com", "tittbit.in",
        "tmail.ws", "tmailinator.com", "toiea.com", "tradermail.info", "trash-amil.com",
        "trash-mail.at", "trash-mail.cf", "trash-mail.com", "trash-mail.de",
        "trash-mail.ga", "trash-mail.gq", "trash-mail.ml", "trash-mail.tk",
        "trash2009.com", "trash2010.com", "trash2011.com", "trashdevil.com",
        "trashdevil.de", "trashemail.de", "trashmail.at", "trashmail.com",
        "trashmail.de", "trashmail.me", "trashmail.net", "trashmail.org",
        "trashmail.ws", "trashymail.com", "trashymail.net", "trbvm.com",
        "trialmail.de", "trillianpro.com", "turual.com", "twinmail.de",
        "tyldd.com", "uggsrock.com", "upliftnow.com", "uplipht.com", "venompen.com",
        "veryrealemail.com", "viditag.com", "viewcastmedia.com", "viewcastmedia.net",
        "viewcastmedia.org", "vpn.st", "vsimcard.com", "vubby.com", "wasteland.rfc822.org",
        "webemail.me", "webm4il.info", "weg-werf-email.de", "wegwerf-emails.de",
        "wegwerfemail.com", "wegwerfemail.de", "wegwerfemail.net", "wegwerfemail.org",
        "wegwerfemailadresse.com", "wegwerfmail.de", "wegwerfmail.info",
        "wegwerfmail.net", "wegwerfmail.org", "wh4f.org", "whyspam.me",
        "willhackforfood.biz", "willselfdestruct.com", "winemaven.info",
        "wronghead.com", "wuzup.net", "wuzupmail.net", "www.e4ward.com",
        "www.gishpuppy.com", "www.mailinator.com", "wwwnew.eu", "x.ip6.li",
        "xagloo.com", "xemaps.com", "xents.com", "xmaily.com", "xoxy.net",
        "yep.it", "yogamaven.com", "yopmail.com", "yopmail.fr", "yopmail.net",
        "ypmail.webarnak.fr.eu.org", "yuurok.com", "z1p.biz", "za.com",
        "zehnminuten.de", "zehnminutenmail.de", "zippymail.info", "zoaxe.com",
        "zoemail.org", "zomg.info",
    }

    def __init__(self, config: Any) -> None:
        super().__init__("email_validate", config)
        self.resolver = dns.resolver.Resolver()
        self.resolver.timeout = 5

    async def run(self, target: str, **kwargs: Any) -> dict[str, Any]:
        if not self.validate_target(target):
            return self.format_result({}, ["Invalid email target"])

        results = {
            "email": target,
            "format_valid": False,
            "mx_valid": False,
            "smtp_valid": False,
            "is_disposable": False,
            "mx_records": [],
            "smtp_details": {},
        }
        errors = []

        # 1. Format validation
        try:
            validation = validate_email(target)
            results["format_valid"] = True
            results["normalized"] = validation.email
            results["local_part"] = validation.local_part
            results["domain"] = validation.domain
        except EmailNotValidError as e:
            errors.append(f"Format validation failed: {str(e)}")
            return self.format_result(results, errors)

        # 2. Disposable check
        domain = results["domain"]
        results["is_disposable"] = domain.lower() in self.DISPOSABLE_PROVIDERS

        # 3. MX record check
        try:
            mx_answers = self.resolver.resolve(domain, "MX")
            results["mx_valid"] = True
            results["mx_records"] = [
                {"priority": r.preference, "server": str(r.exchange).rstrip(".")}
                for r in mx_answers
            ]
        except dns.resolver.NoAnswer:
            errors.append("No MX records found")
        except Exception as e:
            errors.append(f"MX lookup failed: {str(e)}")

        # 4. SMTP verification (VRFY/RCPT TO)
        if results["mx_valid"] and kwargs.get("verify_smtp", True):
            smtp_result = await self._verify_smtp(target, results["mx_records"])
            results["smtp_valid"] = smtp_result["valid"]
            results["smtp_details"] = smtp_result

        return self.format_result(results, errors)

    async def _verify_smtp(self, email: str, mx_records: list[dict]) -> dict[str, Any]:
        domain = email.split("@")[1]

        for mx in sorted(mx_records, key=lambda x: x["priority"]):
            server = mx["server"]
            try:
                loop = asyncio.get_event_loop()

                def smtp_check():
                    try:
                        with smtplib.SMTP(server, 25, timeout=10) as smtp:
                            smtp.ehlo()
                            # Try VRFY first
                            code, message = smtp.verify(email.split("@")[0])
                            if code == 250:
                                return {"valid": True, "method": "VRFY", "server": server, "response": str(message)}

                            # Fallback to RCPT TO
                            smtp.mail("test@example.com")
                            code, message = smtp.rcpt(email)
                            if code == 250:
                                return {"valid": True, "method": "RCPT TO", "server": server, "response": str(message)}
                            elif code == 550:
                                return {"valid": False, "method": "RCPT TO", "server": server, "response": str(message), "reason": "Mailbox unavailable"}
                            else:
                                return {"valid": False, "method": "RCPT TO", "server": server, "response": str(message)}
                    except Exception as e:
                        return {"valid": False, "server": server, "error": str(e)}

                result = await asyncio.wait_for(
                    loop.run_in_executor(None, smtp_check),
                    timeout=15
                )

                if result.get("valid"):
                    return result

            except Exception as e:
                continue

        return {"valid": False, "reason": "All MX servers failed"}
