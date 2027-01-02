import ipaddress
import re
from urllib.parse import urlsplit

import tldextract

MAX_URLS = 100
MAX_LEN = 2048

EXTRACT = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)

SHORTENERS = {
    'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'is.gd', 'ow.ly', 'buff.ly',
    'rebrand.ly', 'cutt.ly', 'shorturl.at', 'tiny.cc', 'rb.gy',
}
SUSPICIOUS_TLDS = {
    'tk', 'ml', 'ga', 'cf', 'gq', 'zip', 'mov', 'top', 'click', 'icu',
    'cyou', 'buzz', 'rest', 'country', 'kim', 'loan', 'work',
}
KEYWORDS = (
    'login', 'signin', 'verify', 'secure', 'account', 'update', 'confirm',
    'banking', 'wallet', 'password',
)
BRANDS = {
    'paypal': {'paypal.com', 'paypal.me'},
    'apple': {'apple.com', 'icloud.com'},
    'microsoft': {'microsoft.com', 'live.com', 'office.com', 'microsoftonline.com', 'outlook.com', 'windows.com', 'azure.com'},
    'google': {'google.com', 'googleapis.com', 'gstatic.com', 'youtube.com', 'goo.gl', 'withgoogle.com', 'googleusercontent.com', 'gmail.com'},
    'amazon': {'amazon.com', 'amazonaws.com'},
    'netflix': {'netflix.com', 'nflxvideo.net'},
    'facebook': {'facebook.com', 'fb.com', 'fbcdn.net'},
    'instagram': {'instagram.com'},
    'linkedin': {'linkedin.com', 'licdn.com'},
    'github': {'github.com', 'github.io', 'githubusercontent.com', 'githubassets.com'},
    'dropbox': {'dropbox.com', 'dropboxusercontent.com'},
    'docusign': {'docusign.com', 'docusign.net'},
    'binance': {'binance.com', 'binance.us'},
    'coinbase': {'coinbase.com'},
    'metamask': {'metamask.io'},
    'whatsapp': {'whatsapp.com', 'whatsapp.net'},
    'dhl': {'dhl.com', 'dhl.de'},
    'fedex': {'fedex.com'},
}
POINTS = {
    'dangerousScheme': 90,
    'brandImpersonation': 40,
    'ipHost': 30,
    'userInfoInUrl': 30,
    'idnHost': 30,
    'unknownTld': 20,
    'suspiciousTld': 15,
    'urlShortener': 15,
    'noHttps': 10,
    'nonStandardPort': 10,
    'manySubdomains': 10,
    'hyphenHeavyHost': 10,
    'suspiciousKeywords': 10,
    'longUrl': 10,
}

DANGEROUS = re.compile(r'^(javascript|data|vbscript|file):')
HAS_SCHEME = re.compile(r'^[a-z][a-z0-9+.\-]*://')
HOST_OK = re.compile(r'^[a-z0-9_.\-]+$')
WHITESPACE = re.compile(r'\s')


def _result(url, status, verdict, score, signals, host, reg, scheme, brand, error):
    if status != 'ok':
        summary = error
    elif signals:
        summary = 'Flags: ' + ', '.join(signals)
    else:
        summary = 'No risk signals found (heuristic check, not a guarantee).'
    return {
        'url': url,
        'status': status,
        'verdict': verdict,
        'riskScore': score,
        'signals': signals if signals is not None else [],
        'summary': summary,
        'host': host,
        'registeredDomain': reg,
        'scheme': scheme,
        'impersonates': brand,
        'error': error,
    }


def _invalid(url, msg):
    return _result(url if isinstance(url, str) else str(url), 'invalid_input', 'unknown', None, [], '', '', '', '', msg)


def _variants(host):
    leet = host.translate(str.maketrans('0135', 'oles'))
    leet_i = host.translate(str.maketrans('0135', 'oies'))
    return {host, leet, leet_i, host.replace('rn', 'm'), leet.replace('rn', 'm')}


def _has_brand(brand, text):
    for token in re.split(r'[.\-]', text):
        if not token:
            continue
        if token == brand or (len(brand) >= 6 and brand in token):
            return True
    return False


def _brand_hit(host, ext, reg):
    variants = _variants(host)
    tld_last = ext.suffix.rsplit('.', 1)[-1] if ext.suffix else ''
    for brand, officials in BRANDS.items():
        if not any(_has_brand(brand, v) for v in variants):
            continue
        if reg in officials:
            continue
        if ext.domain == brand and ext.suffix and (
            ext.suffix == 'com' or (len(tld_last) == 2 and tld_last not in SUSPICIOUS_TLDS)
        ):
            continue
        return brand
    return ''


def _verdict(score):
    if score >= 60:
        return 'high_risk'
    if score >= 30:
        return 'suspicious'
    return 'low_risk'


def _check(raw):
    if not isinstance(raw, str) or not raw.strip():
        return _invalid(raw, 'URL must be a non-empty string')
    url = raw.strip()
    if len(url) > MAX_LEN:
        return _invalid(raw, f'URL is longer than {MAX_LEN} characters')
    if WHITESPACE.search(url):
        return _invalid(raw, 'URL contains whitespace')
    low = url.lower()
    if DANGEROUS.match(low):
        return _result(raw, 'ok', 'high_risk', POINTS['dangerousScheme'], ['dangerousScheme'], '', '', low.split(':')[0], '', '')
    if not HAS_SCHEME.match(low):
        url = 'https:' + url if url.startswith('//') else 'https://' + url
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        return _invalid(raw, 'URL could not be parsed (bad host or port)')
    scheme = parts.scheme.lower()
    if scheme not in ('http', 'https'):
        return _invalid(raw, f'unsupported scheme "{scheme}"; only http and https are checked')
    host = (parts.hostname or '').rstrip('.')
    if not host:
        return _invalid(raw, 'URL has no host')

    is_ip = False
    try:
        ipaddress.ip_address(host)
        is_ip = True
    except ValueError:
        pass

    if not is_ip:
        if host.isascii() and not HOST_OK.match(host):
            return _invalid(raw, 'host contains invalid characters')
        if '..' in host or host.startswith('.') or '.' not in host:
            return _invalid(raw, 'host is not a valid domain name')

    signals = []
    brand = ''
    reg = ''
    if scheme == 'http':
        signals.append('noHttps')
    if port is not None and port not in (80, 443):
        signals.append('nonStandardPort')
    if parts.username is not None or '@' in parts.netloc:
        signals.append('userInfoInUrl')
    if len(url) > 150:
        signals.append('longUrl')
    text = host + (parts.path or '').lower()
    if sum(1 for k in KEYWORDS if k in text) >= 2:
        signals.append('suspiciousKeywords')

    if is_ip:
        signals.append('ipHost')
    else:
        if (not host.isascii()) or any(label.startswith('xn--') for label in host.split('.')):
            signals.append('idnHost')
        if host.replace('xn--', '').count('-') >= 3:
            signals.append('hyphenHeavyHost')
        ext = EXTRACT(host)
        if ext.suffix and ext.domain:
            reg = ext.domain + '.' + ext.suffix
            tld_last = ext.suffix.rsplit('.', 1)[-1]
            if tld_last in SUSPICIOUS_TLDS:
                signals.append('suspiciousTld')
        else:
            reg = host
            signals.append('unknownTld')
        if reg in SHORTENERS:
            signals.append('urlShortener')
        if ext.subdomain and len(ext.subdomain.split('.')) >= 4:
            signals.append('manySubdomains')
        brand = _brand_hit(host, ext, reg)
        if brand:
            signals.append('brandImpersonation')

    score = min(100, sum(POINTS[s] for s in signals))
    return _result(raw, 'ok', _verdict(score), score, signals, host, reg, scheme, brand, '')


def run(data: dict) -> list[dict]:
    if not isinstance(data, dict):
        raise ValueError('input must be an object')
    urls = data.get('urls')
    if not isinstance(urls, list) or not urls:
        raise ValueError('"urls" must be a non-empty list of strings')
    if len(urls) > MAX_URLS:
        raise ValueError(f'"urls" can contain at most {MAX_URLS} items')
    return [_check(u) for u in urls]
