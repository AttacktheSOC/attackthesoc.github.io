+++
title = "Advanced KQL for Security"
description = "A free course on statistics, time series and the rest of the KQL that detection engineers rarely get taught. The focus is on when to use each function."
showDate = false
groupByYear = false
orderByWeight = true
weight = 1
+++

{{< lead >}}
You can join, union and `parse_json` in your sleep. This is what comes next.
{{< /lead >}}

Plenty of courses teach you *how* a KQL function works. This one starts with **when you'd use it**, and just as important, when you wouldn't. Every module gives you an attack that ordinary queries miss, then builds the detection that finds it.

You'll practice on a month of logs from a made-up company with 1,000 employees. There are 26 million rows, with a handful of attacks hidden in them and plenty of harmless things that look just as bad. It all runs in a free Azure Data Explorer cluster, and each lesson ends with a version for advanced hunting in Microsoft Defender.

**Who it's for:** detection engineers, threat hunters and analysts who already write KQL most days.

**What it costs:** nothing. You don't need an Azure subscription or a credit card.

**Start here:** [set up your lab]({{< relref "setup" >}}), then go to [module 1]({{< relref "01-toscalar-and-materialize" >}}). All the files are on [GitHub](https://github.com/AttacktheSOC/advanced-kql-for-security).

## What's in the course

| Module | You'll learn | You'll find |
| --- | --- | --- |
| [1. One number to compare against]({{< relref "01-toscalar-and-materialize" >}}) | `toscalar()`, `materialize()` | A password spray |
| [2. What normal looks like]({{< relref "02-what-normal-looks-like" >}}) | Percentiles, median absolute deviation, `tdigest()` | A bulk download |
| [3. Compared to whom?]({{< relref "03-compared-to-whom" >}}) | Peer groups, surprise, `jaccard_index()` | An account that isn't acting like its department |
| [4. Rare and first seen]({{< relref "04-rare-and-first-seen" >}}) | `dcount()`, `arg_min()`, `leftanti`, `hll()` | Something nobody has run before |
| [5. Finding what isn't there]({{< relref "05-time-as-a-series" >}}) | `make-series`, `series_fir()`, gap filling | A server that went silent |
| [6. Know what normal looks like at 3 a.m.]({{< relref "06-seasonality-and-anomalies" >}}) | `series_decompose_anomalies()`, `series_periods_detect()` | An attacker reading mail at night |
| [7. Catching the patient thief]({{< relref "07-slow-changes" >}}) | `series_fit_line()`, `series_fit_2lines()` | Data theft that grows a little each day |
| [8. Finding the malware that calls home]({{< relref "08-beaconing" >}}) | `prev()`, `percentiles()`, jitter | A beacon hiding in 12 million connections |
| [9. Get the story in the right order]({{< relref "09-order-and-timing" >}}) | `scan` | MFA fatigue, a sign-in and an inbox rule |
| [10. Find what the attack has in common]({{< relref "10-common-patterns" >}}) | `autocluster`, `basket`, `diffpatterns` | The one thing that ties the spray together |
| [11. Is it really different?]({{< relref "11-is-it-really-different" >}}) | `welch_test()`, entropy | Randomly generated domains |
| [12. Follow the path]({{< relref "12-follow-the-path" >}}) | `make-graph`, `graph-match` | Lateral movement |
| [Capstone: one risk score]({{< relref "13-capstone-risk-score" >}}) | All of it | Whoever adds up to trouble |

## Which module do you need?

The course works from start to finish, but you can also start from the question in front of you.

| Your question | Go to |
| --- | --- |
| Is this hour or this total too high for the whole company? | [1. One number to compare against]({{< relref "01-toscalar-and-materialize" >}}) |
| Is this day huge for this person? | [2. What normal looks like]({{< relref "02-what-normal-looks-like" >}}) |
| Does this person act like their team? | [3. Compared to whom?]({{< relref "03-compared-to-whom" >}}) |
| Has anyone here done this before? | [4. Rare and first seen]({{< relref "04-rare-and-first-seen" >}}) |
| Did something stop talking? | [5. Finding what isn't there]({{< relref "05-time-as-a-series" >}}) |
| Is this normal for this hour of the week? | [6. Know what normal looks like at 3 a.m.]({{< relref "06-seasonality-and-anomalies" >}}) |
| Is something creeping up a little every day? | [7. Catching the patient thief]({{< relref "07-slow-changes" >}}) |
| Is something calling out on a schedule? | [8. Finding the malware that calls home]({{< relref "08-beaconing" >}}) |
| Did A happen, then B, then C? | [9. Get the story in the right order]({{< relref "09-order-and-timing" >}}) |
| What do all these events share? | [10. Find what the attack has in common]({{< relref "10-common-patterns" >}}) |
| Is this gap real, or just luck? | [11. Is it really different?]({{< relref "11-is-it-really-different" >}}) |
| How did they get from here to there? | [12. Follow the path]({{< relref "12-follow-the-path" >}}) |
| Which of these weak signals belong together? | [Capstone: one risk score]({{< relref "13-capstone-risk-score" >}}) |
