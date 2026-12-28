"""IOC (Indicators of Compromise) extraction utility."""

import re
import ipaddress


class IOCExtractor:
    IP_REGEX = re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b')
    DOMAIN_REGEX = re.compile(r'\b(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,24}\b')
    URL_REGEX = re.compile(r'(?i:https?)://[a-zA-Z0-9-._~:/?#\[\]@!$&\'()*+,;=%]+')
    FILE_SUFFIXES = (".exe", ".dll", ".sys", ".txt", ".csv", ".json", ".log", ".bat")
    SHA256_REGEX = re.compile(r'\b[a-fA-F0-9]{64}\b')
    MD5_REGEX = re.compile(r'\b[a-fA-F0-9]{32}\b')

    @classmethod
    def is_public_ip(cls, ip_str):
        try:
            ip = ipaddress.ip_address(ip_str)
            return not (ip.is_private or ip.is_loopback or ip.is_multicast or ip.is_reserved or ip.is_unspecified)
        except ValueError:
            return False

    @classmethod
    def extract_from_text(cls, text):
        iocs = {
            "ips": set(),
            "domains": set(),
            "urls": set(),
            "sha256": set(),
            "md5": set()
        }

        # IPs
        for ip in cls.IP_REGEX.findall(text):
            if cls.is_public_ip(ip):
                iocs["ips"].add(ip)

        # Scan only the gaps between URLs so standalone occurrences survive.
        def collect_domains(start, end):
            for match in cls.DOMAIN_REGEX.finditer(text, start, end):
                domain = match.group()
                if not domain.lower().endswith(cls.FILE_SUFFIXES) and not cls.IP_REGEX.match(domain):
                    iocs["domains"].add(domain)

        start = 0
        for url in cls.URL_REGEX.finditer(text):
            collect_domains(start, url.start())
            iocs["urls"].add(url.group())
            start = url.end()
        collect_domains(start, len(text))

        # Hashes
        for h in cls.SHA256_REGEX.findall(text):
            iocs["sha256"].add(h.lower())
        for h in cls.MD5_REGEX.findall(text):
            iocs["md5"].add(h.lower())

        return {k: sorted(v) for k, v in iocs.items()}
