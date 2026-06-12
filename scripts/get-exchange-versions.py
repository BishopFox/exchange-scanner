#!/usr/bin/env python3

import os
import json
import re
import datetime

import requests
from bs4 import BeautifulSoup

url = "https://learn.microsoft.com/en-us/exchange/new-features/build-numbers-and-release-dates"
# Write the version table next to the scanner (the repo root, one level up from
# this script) regardless of the current working directory
output_file = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "..", "exchange-versions.json"
)

# Fetch the Exchange Server build info page from Microsoft
try:
    resp = requests.get(url)
    html = resp.text
    dom = BeautifulSoup(html, "html.parser")
except requests.RequestException:
    print("Failed to fetch build data")

# Extract relevant data from the page
data = []
for row in dom("tr"):
    cols = row.find_all("td")
    cols = [ele.text.strip().replace("Â\xa0", "") for ele in cols]
    parsed_row = [ele for ele in cols if ele]
    if parsed_row:
        data.append(parsed_row)

# Parse the data into a version dict, indexed by build number
versions = {}
for row in data:
    if re.search("Exchange( 2000)? Server", row[0]):
        update = ""
        sw_edition = ""
        security_update = ""

        # Updates Microsoft has since recalled (pulled) are flagged "(recalled)"
        recalled = "(recalled)" in row[0]

        # Major version (4-digit year, dotted legacy version, or "SE" for
        # Subscription Edition)
        version = re.findall(
            r"(?:Exchange|Server(?: version)?) (\d{4}|[\d\.]{3}|SE)", row[0]
        )
        # Cumulative updates (CU)
        if "CU" in row[0]:
            cu = re.findall(r"CU(\d+)", row[0])
            update = f"cumulative_update_{cu[0]}"
        # Service packs (SP) - match the SP token only, without consuming any
        # trailing SU/HU token (handled separately below)
        elif "SP" in row[0]:
            sp = re.findall(r"(?:post-)?SP\d+", row[0])
            update = sp[0].lower()
        # Preview / beta edition - tracked independently of the servicing level
        # so it is captured for any release (e.g. a preview of any version)
        if "Preview" in row[0]:
            sw_edition = "preview"
        # Update rollups (RU)
        if "Rollup" in row[0]:
            ur = re.findall(r"Rollup ([\dv\- ]+) ", row[0])
            if update:
                update += f"_rollup_{ur[0]}".replace(" ", "-")
            else:
                update = f"rollup_{ur[0]}".replace(" ", "-")
        # Security updates (SU) and hotfix updates (HU), e.g. "Feb26SU" /
        # "May26HU", including re-released revisions like "Nov24SUv2". These are
        # tracked in their own field rather than appended to the base servicing
        # level: the NVD CPE dictionary has no entries at SU/HU granularity, so
        # they are kept out of the CPE update component but retained here for
        # reference.
        if re.search(r"\w+SU(?:v\d+)?\b", row[0]):
            security_update = re.findall(r"\w+SU(?:v\d+)?\b", row[0])[0].lower()
        elif re.search(r"\w+HU(?:v\d+)?\b", row[0]):
            security_update = re.findall(r"\w+HU(?:v\d+)?\b", row[0])[0].lower()
        # Release date
        release_date = ""
        date_formats = ["%B %d, %Y", "%B%d, %Y", "%B, %Y", "%B %Y"]
        for date_format in date_formats:
            try:
                release_date = datetime.datetime.strftime(
                    datetime.datetime.strptime(row[1], date_format), "%Y-%m-%d"
                )
            except ValueError:
                continue
            else:
                break
        # Add dict entry
        versions.update(
            {
                row[2]: {
                    "product": row[0],
                    "version": version[0] if version else "",
                    "update": update,
                    "security_update": security_update,
                    "sw_edition": sw_edition,
                    "recalled": recalled,
                    "release_date": release_date,
                    "build_long": row[3] if len(row) > 3 else "",
                }
            }
        )

# Export version data to JSON
with open(output_file, "w") as outfile:
    json.dump(versions, outfile, indent=4)
