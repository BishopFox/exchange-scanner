#!/usr/bin/env python3
#
# Microsoft Exchange Server scanner
# by Bishop Fox
#
# usage: exchange-scanner.py [-h] [-q] [-d] [-x TIMEOUT] [-o OUTFILE] (-t TARGET | -l LIST)
#
# optional arguments:
#   -h, --help            show this help message and exit
#   -q, --quiet           Suppress log output (except errors)
#   -d, --debug           Print debugging messages
#   -x TIMEOUT, --timeout TIMEOUT
#                         Set timeout for HTTP requests (defaults to 3 seconds)
#   -o OUTFILE, --outfile OUTFILE
#                         Save output to a file instead of writing to stdout
#   -t TARGET, --target TARGET
#                         A single hostname or IP address to scan
#   -l LIST, --list LIST  File containing a list of hostnames and/or IP addresses to scan (one per line)

import os
import ssl
import sys
import re
import json
import ipaddress
import codecs
import subprocess
import logging
import argparse
import warnings

import requests
import urllib3
import mmh3
from requests.adapters import HTTPAdapter, Retry


class LegacyTlsAdapter(HTTPAdapter):
    """HTTPAdapter that negotiates legacy TLS versions and ciphers.

    Many older Exchange Server deployments only support outdated TLS versions
    and cipher suites that modern OpenSSL builds reject by default. This adapter
    drives all HTTPS connections through an SSLContext that lowers the OpenSSL
    security level, re-enables those ciphers, and allows TLS 1.0+, without
    mutating any process-wide defaults. Certificate verification is disabled to
    match the session's verify=False (targets routinely use self-signed certs).
    """

    def __init__(self, *args, **kwargs):
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        # Accessing the legacy TLS enum members emits a DeprecationWarning;
        # supporting old Exchange servers is intentional here, so suppress it
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            context.minimum_version = ssl.TLSVersion.TLSv1
        context.set_ciphers("ALL:@SECLEVEL=1")
        self._ssl_context = context
        super().__init__(*args, **kwargs)

    def init_poolmanager(self, *args, **kwargs):
        kwargs["ssl_context"] = self._ssl_context
        return super().init_poolmanager(*args, **kwargs)

    def proxy_manager_for(self, *args, **kwargs):
        kwargs["ssl_context"] = self._ssl_context
        return super().proxy_manager_for(*args, **kwargs)


def resolve_hostname(hostname):
    try:
        dns = subprocess.run(  # tools/dnsx -silent -json
            [
                "tools/dnsx",
                "-silent",
                "-json",
            ],
            input=hostname,
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        ips = json.loads(dns.stdout)["a"]
        return ips
    except subprocess.CalledProcessError as err:
        logging.error(err.stderr)
    except Exception as err:
        logging.error(str(err))


def get_path(session, host, ip, scheme, port, path, timeout):
    # Send a GET request and return the response if found
    try:
        resp = session.get(
            f"{scheme}://{ip}:{port}{path}",
            headers={"Host": host},  # specify virtual host
            timeout=timeout,
            allow_redirects=False,  # don't follow redirects, but check content
        )
        resp.raise_for_status()  # redirects don't raise exceptions
        return resp

    # Otherwise, return True for 40X and False for all other errors
    except requests.exceptions.HTTPError as err:
        if err.response.status_code in [400, 401, 403, 404, 405]:
            logging.debug(
                f"HTTP error {err.response.status_code} at {scheme}://{ip}:{port}{path}"
            )
            return True
        else:
            logging.debug(
                f"HTTP error {err.response.status_code} at {scheme}://{ip}:{port}{path}"
            )
            return False
    except requests.exceptions.RequestException:
        logging.debug(f"Connection error at {scheme}://{ip}:{port}{path}")
        return False


def test_web_services(version_table, session, target, scheme, port, timeout):
    # /owa/auth/logon.aspx
    #   - x-owa-version header
    #   - content search: "src: url(\"/owa/auth/"
    #   - content search: "<title>Exchange Log In</title>" or "<title>Microsoft Exchange - Outlook Web Access</title>"
    # /ecp/[major_version]/exporttool/microsoft.exchange.ediscovery.exporttool.application
    #   - content search: "<assemblyIdentity.*version=\"([0-9.]+)\""
    #   - X-FEServer header
    #   - X-BEServer header
    #   - X-CalculatedFETarget header
    #   - X-CalculatedBETarget header
    # /autodiscover/autodiscover.[xml|svc|json]
    #   - x-owa-version header
    #   - X-FEServer header
    #   - X-BEServer header
    #   - X-CalculatedFETarget header
    #   - X-CalculatedBETarget header
    # /favicon.ico
    #   - generate hash with mmh3 and compare to [1356662359, 1768726119, 442749392, 1356662359, -1249852061]

    host = target[0]
    ip = target[1]
    scan_result = {
        "hostname": host,
        "ip_address": ip,
        "build_number": None,
        "exchange_services": [],
    }

    # Check default ECP export tool endpoint
    # This version can be more specific than the OWA login page
    resp = get_path(
        session,
        host,
        ip,
        scheme,
        port,
        "/ecp/Current/exporttool/microsoft.exchange.ediscovery.exporttool.application",
        timeout,
    )
    if isinstance(resp, (bool)):
        # Skip other tests for this port for all connection errors except 40X
        if not resp:
            return scan_result
    else:
        # Extract version from response header if possible
        if "x-owa-version" in resp.headers:
            scan_result["exchange_services"].append(f"{scheme}://{host}:{port}")
            scan_result["build_number"] = resp.headers["x-owa-version"]
            logging.info(
                f"Got build number from response header at {scheme}://{host}:{port}/ecp/Current/exporttool/microsoft.exchange.ediscovery.exporttool.application"
            )
            return scan_result

        # Extract version from assembly string if possible
        elif "assemblyIdentity" in resp.text:
            if f"{scheme}://{host}:{port}" not in scan_result["exchange_services"]:
                scan_result["exchange_services"].append(f"{scheme}://{host}:{port}")
            scan_result["build_number"] = re.findall(
                '<assemblyIdentity.*version="([0-9.]+)"', resp.text
            )[0]
            logging.info(
                f"Got build number from response body at {scheme}://{host}:{port}/ecp/Current/exporttool/microsoft.exchange.ediscovery.exporttool.application"
            )
            return scan_result

        # Look for other headers to confirm this is OWA
        elif (
            "x-feserver" in resp.headers
            or "x-beserver" in resp.headers
            or "x-calculatedfetarget" in resp.headers
            or "x-calculatedbetarget" in resp.headers
        ):
            if f"{scheme}://{host}:{port}" not in scan_result["exchange_services"]:
                scan_result["exchange_services"].append(f"{scheme}://{host}:{port}")
            logging.info(
                f"Identified Exchange service at {scheme}://{host}:{port}/ecp/Current/exporttool/microsoft.exchange.ediscovery.exporttool.application"
            )

    # Check OWA login page
    resp = get_path(session, host, ip, scheme, port, "/owa/auth/logon.aspx", timeout)
    if isinstance(resp, (bool)):
        # Skip other tests for this port for all connection errors except 40X
        if not resp:
            return scan_result
    else:
        # Extract version from response header if possible
        if "x-owa-version" in resp.headers:
            scan_result["exchange_services"].append(f"{scheme}://{host}:{port}")
            scan_result["build_number"] = resp.headers["x-owa-version"]
            logging.info(
                f"Got build number from response header at {scheme}://{host}:{port}/owa/auth/logon.aspx"
            )
            return scan_result

        # Extract version from CSS link if possible
        elif 'src: url("/owa/auth/' in resp.text:
            scan_result["exchange_services"].append(f"{scheme}://{host}:{port}")
            scan_result["build_number"] = re.findall(
                r'src: url\("/owa/auth/([0-9.]+)/', resp.text
            )[0]
            logging.info(
                f"Got build number from response body at {scheme}://{host}:{port}/owa/auth/logon.aspx"
            )
            return scan_result

        # Look for page title to confirm this is OWA
        elif (
            "<title>Exchange Log In</title>" in resp.text
            or "<title>Microsoft Exchange - Outlook Web Access</title>" in resp.text
        ):
            scan_result["exchange_services"].append(f"{scheme}://{host}:{port}")
            logging.info(
                f"Identified Exchange service at {scheme}://{host}:{port}/owa/auth/logon.aspx"
            )

    # Check autodiscover service endpoints
    for extension in ["xml", "svc", "json"]:
        resp = get_path(
            session,
            host,
            ip,
            scheme,
            port,
            f"/autodiscover/autodiscover.{extension}",
            timeout,
        )
        if isinstance(resp, (bool)):
            # Skip other tests for this port for all connection errors except 40X
            if not resp:
                return scan_result
        else:
            # Extract version from response header if possible
            if "x-owa-version" in resp.headers:
                if f"{scheme}://{host}:{port}" not in scan_result["exchange_services"]:
                    scan_result["exchange_services"].append(f"{scheme}://{host}:{port}")
                scan_result["build_number"] = resp.headers["x-owa-version"]
                logging.info(
                    f"Got build number from response body at {scheme}://{host}:{port}/autodiscover/autodiscover.{extension}"
                )
                return scan_result

            # Look for other headers to confirm this is OWA
            elif (
                "x-feserver" in resp.headers
                or "x-beserver" in resp.headers
                or "x-calculatedfetarget" in resp.headers
                or "x-calculatedbetarget" in resp.headers
            ):
                if f"{scheme}://{host}:{port}" not in scan_result["exchange_services"]:
                    scan_result["exchange_services"].append(f"{scheme}://{host}:{port}")
                logging.info(
                    f"Identified Exchange service at {scheme}://{host}:{port}/autodiscover/autodiscover.{extension}"
                )

    # Check version-specific ECP export tool endpoints
    major_versions = []
    for version in version_table.keys():
        major_version = ".".join(version.split(".")[0:3])
        if major_version not in major_versions:
            major_versions.append(major_version)
    for ecp_version in major_versions:
        resp = get_path(
            session,
            host,
            ip,
            scheme,
            port,
            f"/ecp/{ecp_version}/exporttool/microsoft.exchange.ediscovery.exporttool.application",
            timeout,
        )
        if isinstance(resp, (bool)):
            # Skip other tests for this port for all connection errors except 40X
            if not resp:
                return scan_result
        else:
            # Extract version from response header if possible
            if "x-owa-version" in resp.headers:
                scan_result["exchange_services"].append(f"{scheme}://{host}:{port}")
                scan_result["build_number"] = resp.headers["x-owa-version"]
                logging.info(
                    f"Got build number from response header at {scheme}://{host}:{port}/ecp/{ecp_version}/exporttool/microsoft.exchange.ediscovery.exporttool.application"
                )
                return scan_result

            # Extract version from assembly string if possible
            if "assemblyIdentity" in resp.text:
                if f"{scheme}://{host}:{port}" not in scan_result["exchange_services"]:
                    scan_result["exchange_services"].append(f"{scheme}://{host}:{port}")
                scan_result["build_number"] = re.findall(
                    '<assemblyIdentity.*version="([0-9.]+)"', resp.text
                )[0]
                logging.info(
                    f"Got build number from response body at {scheme}://{host}:{port}/ecp/{ecp_version}/exporttool/microsoft.exchange.ediscovery.exporttool.application"
                )
                return scan_result

            # Look for other headers to confirm this is OWA
            elif (
                "x-feserver" in resp.headers
                or "x-beserver" in resp.headers
                or "x-calculatedfetarget" in resp.headers
                or "x-calculatedbetarget" in resp.headers
            ):
                if f"{scheme}://{host}:{port}" not in scan_result["exchange_services"]:
                    scan_result["exchange_services"].append(f"{scheme}://{host}:{port}")
                logging.info(
                    f"Identified Exchange service at {scheme}://{host}:{port}/ecp/{ecp_version}/exporttool/microsoft.exchange.ediscovery.exporttool.application"
                )

    # Check OWA favicon
    owa_favicon_hashes = [
        "1356662359",
        "1768726119",
        "442749392",
        "1356662359",
        "-1249852061",
    ]
    resp = get_path(session, host, ip, scheme, port, "/favicon.ico", timeout)
    if isinstance(resp, (bool)):
        # Skip other tests for this port for all connection errors except 40X
        if not resp:
            return scan_result
    else:
        favicon_hash = mmh3.hash(codecs.encode(resp.content, "base64"))
        if favicon_hash in owa_favicon_hashes:
            if f"{scheme}://{host}:{port}" not in scan_result["exchange_services"]:
                scan_result["exchange_services"].append(f"{scheme}://{host}:{port}")
            logging.info(
                f"Identified Exchange service at {scheme}://{host}:{port}/favicon.ico"
            )
    return scan_result


def test_mail_services(ip):
    # Use fingerprintx to probe mail ports (banner should contain "Microsoft Exchange")
    # Extract version strings from banner if possible
    ports = [25, 110, 143, 587, 993, 995]
    services = ["smtp", "smtps", "pop3", "pop3s", "imap", "imaps"]

    scan_result = {
        "ip_address": ip,
        "build_number": None,
        "exchange_services": [],
    }

    try:
        result = subprocess.run(  # tools/fingerprintx -f -t [target list] --json
            [
                "tools/fingerprintx",
                "-f",
                "-t",
                ",".join(f"{ip}:{port}" for port in ports),
                "--json",
            ],
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
    except subprocess.CalledProcessError as err:
        logging.error(err.stderr)
        return scan_result
    except Exception as err:
        logging.error(str(err))
        return scan_result

    if result.stdout:
        logging.debug(result.stdout)
        for line in result.stdout.split("\n"):
            if line:
                service = json.loads(line)
                # For each service identified, make sure the scheme
                # is mail-related and the banner contains "Microsoft"
                if (
                    service["protocol"] in services
                    and "microsoft" in service["metadata"]["banner"].lower()
                ):
                    scan_result["exchange_services"].append(
                        f"{service['protocol']}://{ip}:{service['port']}"
                    )
                    # Check the banner for a build number
                    build = re.findall(
                        r" ([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+) ",
                        service["metadata"]["banner"],
                    )
                    if build:
                        if not scan_result["build_number"]:
                            # Don't overwrite the build number if it was already found
                            scan_result["build_number"] = build[0]
                        logging.info(
                            f"Got build number from banner at at {service['protocol']}://{ip}:{service['port']}"
                        )
                    else:
                        logging.info(
                            f"Identified Exchange service at {service['protocol']}://{ip}:{service['port']}"
                        )

    return scan_result


def merge_scan_results(result1, result2):
    # Add services from second result to first
    result1["exchange_services"].extend(result2["exchange_services"])
    # Add build number from second result only if missing
    if result2["build_number"] and not result1["build_number"]:
        result1["build_number"] = result2["build_number"]
    return result1


def match_known_builds(version_table, item):
    # No requested build number
    if not item["build_number"]:
        return None

    # Online version - special case
    if item["build_number"].startswith("15.20."):
        return item["build_number"]

    # Exact match
    if item["build_number"] in version_table.keys():
        return item["build_number"]

    # Fuzzy match
    matches = []
    builds = list(version_table.keys())
    builds.reverse()
    # Get all builds that start with the requested number(s)
    for build in builds:
        if build.startswith(item["build_number"]):
            matches.append(build)
    # Return the oldest match
    if matches:
        logging.debug(f"Fuzzy-matched build {item['build_number']} to {matches[0]}")
        return matches[0]
    else:
        return None


def format_update(update):
    # Render a snake_case servicing token (e.g. "cumulative_update_23") as a
    # human-readable label (e.g. "Cumulative Update 23") for output. The CPE
    # strings keep the raw snake_case form.
    if not update:
        return None
    label = update.replace("_", " ").title()
    label = re.sub(r"\bSp(\d)", r"SP\1", label)  # "Sp3" -> "SP3"
    label = re.sub(r"-V(\d)", r"-v\1", label)  # rollup revision "8-V2" -> "8-v2"
    return label


def add_product_details(version_table, item, build_number):
    if build_number and build_number.startswith("15.20."):
        item["product_name"] = "Exchange Online"
        item["major_version"] = "unknown"
        item["update"] = None
        item["security_update"] = None
        item["release_date"] = "unknown"
        item["recalled"] = False
    elif build_number:
        entry = version_table[build_number]
        item["product_name"] = entry["product"]
        item["major_version"] = entry["version"]
        # Base servicing level (CU/SP/rollup; None for an RTM release) and the
        # specific SU/HU patch on top of it (both kept out of the CPE)
        item["update"] = format_update(entry["update"])
        item["security_update"] = entry["security_update"] or None
        item["release_date"] = entry["release_date"]
        item["recalled"] = entry["recalled"]
    elif item["exchange_services"]:
        item["product_name"] = "Exchange Server"
        item["major_version"] = "unknown"
        item["update"] = None
        item["security_update"] = None
        item["release_date"] = "unknown"
        item["recalled"] = False
    else:
        item["product_name"] = None
        item["major_version"] = None
        item["update"] = None
        item["security_update"] = None
        item["release_date"] = None
        item["recalled"] = False
    return item


def add_cpe_strings(version_table, item, build_number):
    item["cpes"] = []

    # CPE 2.3 field order:
    #   part:vendor:product:version:update:edition:language:sw_edition:target_sw:target_hw:other
    #
    # Match the NVD CPE dictionary layout (what vulnerability-correlation tooling
    # matches against): the product stays bare ("exchange_server"), the major
    # version goes in the version field, and the base servicing level (CU/SP/
    # rollup, or "-" for RTM) goes in update. SU/HU granularity is intentionally
    # omitted because the NVD dictionary has no entries at that level. NVD has no
    # Subscription Edition entries yet, so "SE" is emitted as the (placeholder)
    # "subscription_edition" version.
    version = "*"
    update = "*"
    sw_edition = "*"

    entry = version_table.get(build_number)
    if entry:
        if entry["version"] == "SE":
            version = "subscription_edition"
        elif entry["version"]:
            version = entry["version"].lower()
        update = entry["update"] if entry["update"] else "-"
        if entry.get("sw_edition"):
            sw_edition = entry["sw_edition"]
    elif build_number and build_number.startswith("15.20."):
        # Exchange Online has no fixed servicing level
        sw_edition = "online"

    # Edition variants (online, preview) go in the sw_edition component; the
    # legacy CPE 2.2 "edition" component is left unset
    if build_number or item["exchange_services"]:
        item["cpes"].append(
            f"cpe:2.3:a:microsoft:exchange_server:{version}:{update}:*:*:{sw_edition}:*:*:*"
        )
        for service in item["exchange_services"]:
            if "http" in service:
                item["cpes"].append(
                    f"cpe:2.3:a:microsoft:outlook_web_access:{version}:{update}:*:*:{sw_edition}:*:*:*"
                )
                break
    return item


def main():
    # Parse command line arguments
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "-q",
        "--quiet",
        action="store_true",
        help="Suppress log output (except errors)",
    )
    parser.add_argument(
        "-d",
        "--debug",
        action="store_true",
        help="Print debugging messages",
    )
    parser.add_argument(
        "-x",
        "--timeout",
        required=False,
        default=3,  # default to short timeout due to large number of potential requests
        help="Set timeout for HTTP requests (defaults to 3 seconds)",
    )
    parser.add_argument(
        "-o",
        "--outfile",
        type=argparse.FileType("w"),
        help="Save output to a file instead of writing to stdout",
    )
    parse_group = parser.add_mutually_exclusive_group(required=True)
    parse_group.add_argument(
        "-t",
        "--target",
        type=str,
        help="A single hostname or IP address to scan",
    )
    parse_group.add_argument(
        "-l",
        "--list",
        type=argparse.FileType("r"),
        help="File containing a list of hostnames and/or IP addresses to scan (one per line)",
    )
    args = parser.parse_args()

    # Configure logging
    if args.quiet:
        log_level = logging.ERROR
    elif args.debug:
        log_level = logging.DEBUG
    else:
        log_level = logging.INFO
    logging.basicConfig(
        level=log_level,
        format="[%(asctime)s] %(levelname)s: %(message)s",
        datefmt="%Y-%m-%dT%H:%M:%S%z",
    )

    # Check for dependencies
    for dep in ["exchange-versions.json", "tools/dnsx", "tools/fingerprintx"]:
        if not os.path.isfile(dep):
            logging.error(
                "Missing one or more dependencies. Please run 'scripts/install-requirements.sh'"
            )
            sys.exit(1)

    # Set up requests session
    session = requests.Session()
    # Override the default User-Agent while keeping the session's other default
    # headers (Accept, Accept-Encoding, etc.) intact
    session.headers.update(
        {
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/94.0.4606.61 Safari/537.36"
        }
    )
    # Targets frequently present self-signed or expired certificates
    session.verify = False

    # Configure requests to retry once on connection failure, with a short
    # backoff so flaky hosts aren't hammered
    retries = Retry(total=1, backoff_factor=0.3, status_forcelist=[500, 502, 503, 504])
    # Plain adapter for HTTP; the legacy-TLS adapter for HTTPS so old Exchange
    # servers with outdated TLS versions and ciphers can still be reached
    session.mount("http://", HTTPAdapter(max_retries=retries))
    session.mount("https://", LegacyTlsAdapter(max_retries=retries))

    # Disable certificate warnings
    urllib3.disable_warnings(category=urllib3.exceptions.InsecureRequestWarning)

    # Load Exchange Server version table
    with open("exchange-versions.json") as versions_file:
        version_table = json.load(versions_file)

    # Get initial target list
    initial_targets = []
    if args.target:
        initial_targets = [args.target]
    elif args.list:
        initial_targets = args.list.read().splitlines()

    # Resolve hostnames to IPs
    targets = []  # Each target is a tuple (hostname, ip)
    ips = []
    for target in initial_targets:
        try:  # Test if it is a valid IPv4 or IPv6 string
            ipaddress.ip_address(target)
            targets.append((target, target))
            if target not in ips:
                ips.append(target)
        except ValueError:  # It's a hostname: resolve it
            ips = resolve_hostname(target)
            for ip in ips:
                targets.append((target, ip))
                if ip not in ips:
                    ips.append(target)

    output = []

    # Test web services by hostname and IP address
    for target in targets:
        logging.info(f"Testing web services on {target[0]}")
        scan_result = merge_scan_results(
            test_web_services(
                version_table, session, target, "https", "443", int(args.timeout)
            ),
            test_web_services(
                version_table, session, target, "http", "80", int(args.timeout)
            ),
        )
        output.append(scan_result)

    # Test mail services by IP address
    for ip in ips:
        logging.info(f"Testing mail services on {ip}")
        scan_result = test_mail_services(ip)
        # Update all corresponding hostname/ip pairs with results
        if scan_result["exchange_services"]:
            for item in output:
                if item["ip_address"] == ip:
                    item = merge_scan_results(item, scan_result)

    # If we got build numbers, add product details and CPEs
    for item in output:
        build = match_known_builds(version_table, item)
        item = add_product_details(version_table, item, build)
        item = add_cpe_strings(version_table, item, build)

    # Output scan results as JSON
    if args.outfile:
        with open(args.outfile, "w") as outfile:
            outfile.write(json.dumps(output, indent=4))
            logging.info(f"Results saved to {args.outfile}")
    else:
        print(json.dumps(output, indent=4))


if __name__ == "__main__":
    main()
