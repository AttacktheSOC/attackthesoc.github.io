+++
title = "Day in the Life: {{ replace .File.ContentBaseName "-" " " | title }}"
date = {{ .Date }}
draft = true
categories = ["Day in the Life"]
tags = ["Day in the Life", "Career"]
description = "An unfiltered look inside the day-to-day reality, weekend lab simulation, and career pathways of a [Role Title]."
showAuthor = false
showAuthorBottom = false

# Card image: drop a guest headshot or fallback image named `feature.jpg` / `feature.png`
# in this post's folder so Blowfish renders it on the grid and homepage cards.
# Tip: if using a portrait headshot and the card crops the top of the head, uncomment:
# imagePositionFeature = "50% 20%"
#
# Guest attribution & optional socials (rendered at the bottom of the post).
# Leave any field blank ("") to omit it cleanly (works for anonymous guests too).
[guest]
  name = ""          # e.g. "Jane Doe" or "Anonymous"
  role = ""          # e.g. "SOC Analyst Tier 2" or "GRC Administrator"
  org = ""           # e.g. "Mid-size MSSP" or "Healthcare Enterprise" (optional)
  bio = ""           # optional 1-2 sentence bio
  image = ""         # optional: bundle filename e.g. "avatar.jpg" or "feature.jpg" (blank to omit)
  [guest.socials]
    linkedin = ""
    github = ""
    bluesky = ""
    x-twitter = ""
    mastodon = ""
    website = ""
    blog = ""
    youtube = ""
    email = ""
+++

<!-- Write a 1-2 sentence intro here. Keep the `more` divider right below it so grid cards show ONLY this clean summary (not the Role Character Sheet table). -->

<!--more-->

## Role Character Sheet

| Stat | Details |
| :--- | :--- |
| **Role & Domain** | <!-- e.g. Senior GRC Analyst — Governance, Risk & Compliance --> |
| **Org Flavor** | <!-- e.g. 500-person SaaS company / MSSP / Fortune 500 --> |
| **Experience** | <!-- e.g. 5 years in infosec / 2 years in this role --> |
| **On-Call / Stress Meter** | <!-- e.g. 2/5 — Rare after-hours work except during audit crunch --> |
| **Alignment / Spirit Animal** | <!-- Optional fun stat, e.g. Lawful Good / Spreadsheet Owl --> |

### The Reality Pie Chart

{{< mermaid >}}
pie showData
    title Average Week Breakdown (%)
    "Hands-on Technical / Building" : 35
    "Writing, Docs & Evidence" : 25
    "Meetings & Stakeholders" : 20
    "Unplanned Fires" : 10
    "Research & Learning" : 10
{{< /mermaid >}}

---

## Reality vs. Reputation

### The Movie Version vs. Tuesday at 10:30 AM
<!-- Answer to Q1 -->

### One Real (Sanitized) Problem, Start to Finish
<!-- Answer to Q2 -->

### The Unsexy 40%
<!-- Answer to Q3 -->

---

## Under the Hood

### Your "Desert Island" Top 3
<!-- Answer to Q4 -->

### The Classic Gray-Area Call
<!-- Answer to Q5 -->

### Who You Really Spend Time Talking To
<!-- Answer to Q6 -->

---

## Breaking the Catch-22

{{< alert "fire" >}}
**The $0 Weekend Simulation** — *Try a real piece of this role on your own time:*

<!-- Answer to Q7: paste the guest's hands-on home lab / practice simulation here -->
{{< /alert >}}

### The Portfolio Artifact That Earns an Interview
<!-- Answer to Q8 -->

### The Rabbit Hole to Skip
<!-- Answer to Q9 -->

---

## Career Maps & Pivots

### The Unlikely Cheat Code
<!-- Answer to Q10 -->

### Who Would Love This Chair vs. Who Would Hate It
<!-- Answer to Q11 -->

### The Lateral Map (Pivoting In & Pivoting Out)
<!-- Answer to Q12 -->

---

## Lightning Round

### Learned It the Hard Way
<!-- Answer to Q13 -->

### Your Infosec Career Hot Take
<!-- Answer to Q14 -->

### Worthwhile Resources
<!-- Answer to Q15 (socials are rendered automatically in the Guest Card below) -->
