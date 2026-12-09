package verifier

import "strings"

// rolePrefixes contains common non-personal role/group mailbox prefixes.
var rolePrefixes = map[string]struct{}{
	"abuse": {}, "accounting": {}, "accounts": {}, "admin": {}, "administration": {},
	"admissions": {}, "advertising": {}, "alerts": {}, "all": {}, "billing": {},
	"bookings": {}, "careers": {}, "compliance": {}, "contact": {}, "customerservice": {},
	"dev": {}, "devops": {}, "do-not-reply": {}, "donotreply": {}, "editor": {},
	"editorial": {}, "enquiries": {}, "enquiry": {}, "events": {}, "feedback": {},
	"finance": {}, "founders": {}, "general": {}, "hello": {}, "help": {},
	"helpdesk": {}, "hi": {}, "hostmaster": {}, "hr": {}, "info": {},
	"information": {}, "inquiries": {}, "inquiry": {}, "investors": {}, "it": {},
	"jobs": {}, "legal": {}, "mail": {}, "mailer-daemon": {}, "marketing": {},
	"media": {}, "news": {}, "newsletter": {}, "no-reply": {}, "noc": {},
	"noreply": {}, "notifications": {}, "office": {}, "operations": {}, "ops": {},
	"orders": {}, "partners": {}, "partnerships": {}, "payments": {}, "payroll": {},
	"postmaster": {}, "pr": {}, "press": {}, "privacy": {}, "procurement": {},
	"reception": {}, "recruiting": {}, "recruitment": {}, "registrar": {}, "reservations": {},
	"root": {}, "sales": {}, "security": {}, "service": {}, "services": {},
	"shipping": {}, "social": {}, "spam": {}, "staff": {}, "subscribe": {},
	"support": {}, "sysadmin": {}, "team": {}, "tech": {}, "unsubscribe": {},
	"webmaster": {}, "welcome": {},
}

// freeProviders contains major consumer/free email domains.
var freeProviders = map[string]struct{}{
	"gmail.com": {}, "googlemail.com": {}, "yahoo.com": {}, "yahoo.co.uk": {},
	"yahoo.ca": {}, "yahoo.fr": {}, "yahoo.de": {}, "ymail.com": {}, "rocketmail.com": {},
	"hotmail.com": {}, "hotmail.co.uk": {}, "hotmail.fr": {}, "outlook.com": {},
	"live.com": {}, "msn.com": {}, "icloud.com": {}, "me.com": {}, "mac.com": {},
	"aol.com": {}, "proton.me": {}, "protonmail.com": {}, "pm.me": {},
	"zoho.com": {}, "zohomail.com": {}, "yandex.com": {}, "yandex.ru": {},
	"mail.ru": {}, "gmx.com": {}, "gmx.de": {}, "gmx.net": {}, "web.de": {},
	"fastmail.com": {}, "fastmail.fm": {}, "tutanota.com": {}, "tuta.io": {},
	"mail.com": {}, "inbox.com": {}, "hey.com": {}, "qq.com": {}, "163.com": {},
	"126.com": {}, "sina.com": {}, "naver.com": {}, "daum.net": {}, "rediffmail.com": {},
	"comcast.net": {}, "verizon.net": {}, "att.net": {}, "sbcglobal.net": {}, "cox.net": {},
	"btinternet.com": {}, "sky.com": {}, "orange.fr": {}, "free.fr": {}, "libero.it": {},
}

// disposableDomains contains widely used temporary/throwaway email domains.
var disposableDomains = map[string]struct{}{
	"10minutemail.com": {}, "10minutemail.net": {}, "10minutemail.org": {},
	"20minutemail.com": {}, "33mail.com": {}, "anonbox.net": {}, "armyspy.com": {},
	"binkmail.com": {}, "bobmail.info": {}, "bofthew.com": {}, "burnermail.io": {},
	"byom.de": {}, "cock.li": {}, "cool.fr.nf": {}, "courriel.fr.nf": {},
	"cuvox.de": {}, "dayrep.com": {}, "deadaddress.com": {}, "discard.email": {},
	"discardmail.com": {}, "discardmail.de": {}, "disposable.cf": {}, "disposable.ga": {},
	"disposable.ml": {}, "disposableaddress.com": {}, "disposableemailaddresses.com": {},
	"dispostable.com": {}, "dodgeit.com": {}, "dodgit.com": {}, "dontreg.com": {},
	"drdrb.net": {}, "dropmail.me": {}, "dump-email.info": {}, "e4ward.com": {},
	"einrot.com": {}, "email60.com": {}, "emaildienst.de": {}, "emailias.com": {},
	"emailondeck.com": {}, "emailsensei.com": {}, "emailtemporario.com.br": {},
	"emailwarden.com": {}, "emz.net": {}, "eyepaste.com": {}, "fakeinbox.com": {},
	"fakemail.net": {}, "fakemailgenerator.com": {}, "filzmail.com": {}, "fleckens.hu": {},
	"getairmail.com": {}, "getnada.com": {}, "getonemail.com": {}, "gishpuppy.com": {},
	"grr.la": {}, "guerrillamail.biz": {}, "guerrillamail.com": {}, "guerrillamail.de": {},
	"guerrillamail.info": {}, "guerrillamail.net": {}, "guerrillamail.org": {},
	"guerrillamailblock.com": {}, "gustr.com": {}, "harakirimail.com": {}, "hatespam.org": {},
	"hidemail.de": {}, "hmamail.com": {}, "hopemail.biz": {}, "ieatspam.eu": {},
	"ieatspam.info": {}, "imgof.com": {}, "imstations.com": {}, "inboxalias.com": {},
	"inboxbear.com": {}, "incognitomail.com": {}, "incognitomail.net": {}, "incognitomail.org": {},
	"instant-mail.de": {}, "ipoo.org": {}, "jetable.com": {}, "jetable.fr.nf": {},
	"jetable.net": {}, "jetable.org": {}, "jourrapide.com": {}, "junk1e.com": {},
	"kasmail.com": {}, "keepmymail.com": {}, "killmail.com": {}, "killmail.net": {},
	"klzlk.com": {}, "koszmail.pl": {}, "kurzepost.de": {}, "letthemeatspam.com": {},
	"lhsdv.com": {}, "lifebyfood.com": {}, "link2mail.net": {}, "litedrop.com": {},
	"lol.ovpn.to": {}, "lookugly.com": {}, "lopl.co.cc": {}, "lortemail.dk": {},
	"lr78.com": {}, "m4ilweb.info": {}, "maboard.com": {}, "mail-temporaire.fr": {},
	"mail.by": {}, "mail.mezimages.net": {}, "mail2rss.org": {}, "mail333.com": {},
	"mail4trash.com": {}, "mailbidon.com": {}, "mailblocks.com": {}, "mailcatch.com": {},
	"maildrop.cc": {}, "maileater.com": {}, "mailexpire.com": {}, "mailfa.tk": {},
	"mailforspam.com": {}, "mailfreeonline.com": {}, "mailguard.me": {}, "mailin8r.com": {},
	"mailinater.com": {}, "mailinator.com": {}, "mailinator.net": {}, "mailinator.org": {},
	"mailinator2.com": {}, "mailincubator.com": {}, "mailismagic.com": {}, "mailme.ir": {},
	"mailme.lv": {}, "mailmetrash.com": {}, "mailmoat.com": {}, "mailnesia.com": {},
	"mailnull.com": {}, "mailorg.org": {}, "mailpick.biz": {}, "mailrock.biz": {},
	"mailscrap.com": {}, "mailshell.com": {}, "mailsiphon.com": {}, "mailslite.com": {},
	"mailtemp.info": {}, "mailtome.de": {}, "mailtothis.com": {}, "mailtrash.net": {},
	"mailtv.net": {}, "mailtv.tv": {}, "mailzilla.com": {}, "mailzilla.org": {},
	"makemetheking.com": {}, "mbx.cc": {}, "mega.zik.dj": {}, "meinspamschutz.de": {},
	"meltmail.com": {}, "messagebeamer.de": {}, "mierdamail.com": {}, "mintemail.com": {},
	"moburl.com": {}, "mohmal.com": {}, "moncourrier.fr.nf": {}, "monemail.fr.nf": {},
	"monmail.fr.nf": {}, "mt2009.com": {}, "mt2014.com": {}, "mycleaninbox.net": {},
	"mypartyclip.de": {}, "myphantomemail.com": {}, "myspaceinc.com": {}, "myspaceinc.net": {},
	"myspacepimpedup.com": {}, "mytemp.email": {}, "mytrashmail.com": {}, "nada.email": {},
	"nada.ltd": {}, "neomailbox.com": {}, "nepwk.com": {}, "nervmich.net": {},
	"nervtmich.net": {}, "netmails.com": {}, "netmails.net": {}, "netzidiot.de": {},
	"neverbox.com": {}, "no-spam.ws": {}, "nobulk.com": {}, "noclickemail.com": {},
	"nogmailspam.info": {}, "nomail.xl.cx": {}, "nomail2me.com": {}, "nomorespamemails.com": {},
	"nospam.ze.tc": {}, "nospam4.us": {}, "nospamfor.us": {}, "nospamthanks.info": {},
	"notmailinator.com": {}, "nowmymail.com": {}, "nurfuerspam.de": {}, "nus.edu.sg": {},
	"nwldx.com": {}, "objectmail.com": {}, "obobbo.com": {}, "oneoffemail.com": {},
	"onewaymail.com": {}, "online.ms": {}, "oopi.org": {}, "ordinaryamerican.net": {},
	"otherinbox.com": {}, "ourklips.com": {}, "outlawspam.com": {}, "ovpn.to": {},
	"owlpic.com": {}, "pancakemail.com": {}, "pimpedupmyspace.com": {}, "pjjkp.com": {},
	"politikerclub.de": {}, "poofy.org": {}, "pookmail.com": {}, "privacy.net": {},
	"proxymail.eu": {}, "prtnx.com": {}, "putthisinyourspamdatabase.com": {}, "quickinbox.com": {},
	"rcpt.at": {}, "reallymymail.com": {}, "recode.me": {}, "recursor.net": {},
	"regbypass.com": {}, "rhyta.com": {}, "rklips.com": {}, "rmqkr.net": {},
	"rppkn.com": {}, "rtrtr.com": {}, "s0ny.net": {}, "safe-mail.net": {},
	"safersignup.de": {}, "safetymail.info": {}, "safetypost.de": {}, "sandelf.de": {},
	"saynotospams.com": {}, "selfdestructingmail.com": {}, "sendspamhere.com": {},
	"sharklasers.com": {}, "shieldemail.com": {}, "shiftmail.com": {}, "shitmail.me": {},
	"shortmail.net": {}, "sibmail.com": {}, "skeefmail.com": {}, "slaskpost.se": {},
	"slopsbox.com": {}, "smellfear.com": {}, "snakemail.com": {}, "sneakemail.com": {},
	"sofimail.com": {}, "sofort-mail.de": {}, "sogetthis.com": {}, "soodonims.com": {},
	"spam.la": {}, "spam.su": {}, "spam4.me": {}, "spamavert.com": {},
	"spambob.com": {}, "spambob.net": {}, "spambob.org": {}, "spambog.com": {},
	"spambog.de": {}, "spambog.ru": {}, "spambox.info": {}, "spambox.irishspringrealty.com": {},
	"spambox.us": {}, "spamcannon.com": {}, "spamcannon.net": {}, "spamcero.com": {},
	"spamcon.org": {}, "spamcorptastic.com": {}, "spamcowboy.com": {}, "spamcowboy.net": {},
	"spamcowboy.org": {}, "spamday.com": {}, "spamex.com": {}, "spamfree24.com": {},
	"spamfree24.de": {}, "spamfree24.eu": {}, "spamfree24.info": {}, "spamfree24.net": {},
	"spamfree24.org": {}, "spamgourmet.com": {}, "spamgourmet.net": {}, "spamgourmet.org": {},
	"spamherelots.com": {}, "spamhereplease.com": {}, "spamhole.com": {}, "spamify.com": {},
	"spaminator.de": {}, "spamkill.info": {}, "spaml.com": {}, "spaml.de": {},
	"spammotel.com": {}, "spamobox.com": {}, "spamoff.de": {}, "spamslicer.com": {},
	"spamspot.com": {}, "spamthis.co.uk": {}, "spamthisplease.com": {}, "spamtrail.com": {},
	"speed.1s.fr": {}, "supergreatmail.com": {}, "supermailer.jp": {}, "suremail.info": {},
	"teleworm.us": {}, "temp-mail.io": {}, "temp-mail.org": {}, "temp-mail.ru": {},
	"tempalias.com": {}, "tempe-mail.com": {}, "tempemail.biz": {}, "tempemail.com": {},
	"tempemail.net": {}, "tempinbox.co.uk": {}, "tempinbox.com": {}, "tempmail.co": {},
	"tempmail.de": {}, "tempmail.eu": {}, "tempmail.it": {}, "tempmail.net": {},
	"tempmail.org": {}, "tempmail.us": {}, "tempmail2.com": {}, "tempmaildemo.com": {},
	"tempmailer.com": {}, "tempmailer.de": {}, "tempomail.fr": {}, "temporarily.de": {},
	"temporarioemail.com.br": {}, "temporaryemail.net": {}, "temporaryforwarding.com": {},
	"temporaryinbox.com": {}, "thanksnospam.info": {}, "thankyou2010.com": {},
	"thisisnotmyrealemail.com": {}, "throwawayemailaddress.com": {}, "tilien.com": {},
	"tmailinator.com": {}, "tradermail.info": {}, "trash-amil.com": {}, "trash-mail.at": {},
	"trash-mail.com": {}, "trash-mail.de": {}, "trash2009.com": {}, "trashemail.de": {},
	"trashmail.at": {}, "trashmail.com": {}, "trashmail.de": {}, "trashmail.me": {},
	"trashmail.net": {}, "trashmail.org": {}, "trashmail.ws": {}, "trashmailer.com": {},
	"trashymail.com": {}, "trashymail.net": {}, "trillianpro.com": {}, "turual.com": {},
	"twinmail.de": {}, "tyldd.com": {}, "uggsrock.com": {}, "upliftnow.com": {},
	"uplipht.com": {}, "venompen.com": {}, "veryrealemail.com": {}, "viditag.com": {},
	"viewcastmedia.com": {}, "viewcastmedia.net": {}, "viewcastmedia.org": {}, "webm4il.info": {},
	"wegwerfadresse.de": {}, "wegwerfemail.de": {}, "wegwerfmail.de": {}, "wegwerfmail.net": {},
	"wegwerfmail.org": {}, "wetrainbayarea.com": {}, "wetrainbayarea.org": {}, "wh4f.org": {},
	"whyspam.me": {}, "willselfdestruct.com": {}, "winemaven.info": {}, "wronghead.com": {},
	"wuzup.net": {}, "wuzupmail.net": {}, "wwwnew.eu": {}, "xagloo.com": {},
	"xemaps.com": {}, "xents.com": {}, "xmaily.com": {}, "xoxy.net": {},
	"yapped.net": {}, "yeah.net": {}, "yep.it": {}, "yogamaven.com": {},
	"yopmail.com": {}, "yopmail.fr": {}, "yopmail.net": {}, "ypmail.webarnak.fr.eu.org": {},
	"yuurok.com": {}, "zehnminutenmail.de": {}, "zippymail.info": {}, "zoaxe.com": {},
	"zoemail.org": {},
}

// IsDisposable reports whether the domain is a known throwaway/disposable email provider.
func IsDisposable(domain string) bool {
	_, ok := disposableDomains[strings.ToLower(domain)]
	return ok
}

// IsFreeProvider reports whether the domain is a major consumer/free email provider.
func IsFreeProvider(domain string) bool {
	_, ok := freeProviders[strings.ToLower(domain)]
	return ok
}

// IsRoleBased reports whether the local part matches a common role/group mailbox.
func IsRoleBased(username string) bool {
	u := strings.ToLower(username)
	// Strip +tag sub-addressing before checking role prefix.
	if idx := strings.Index(u, "+"); idx > 0 {
		u = u[:idx]
	}
	_, ok := rolePrefixes[u]
	return ok
}
