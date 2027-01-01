+++
title = "Module 2: What normal looks like with percentiles and the median absolute deviation"
description = "Measure each person against their own days, and find the one who took 850 files home."
weight = 20
tags = ["KQL", "Advanced KQL"]
authors = ["Dylan Tenebruso"]
showTableOfContents = true
showDate = false
invertPagination = true
summary = "Measure each person against their own days, and find the one who took 850 files home."
draft = false
+++

- **You'll find:** someone who usually downloads five files a day and took 857 on one of them, without alerting on the person who downloads 400 every weekday.
- **Functions:** `percentile()`, `percentiles()`, `stdev()`, `tdigest()`, `percentrank_tdigest()`
- **Table:** `CloudAppEvents`
- **Before you start:** [set up your lab](/courses/advanced-kql/setup/). [Module 1](/courses/advanced-kql/01-toscalar-and-materialize/) explains `materialize()` and introduces the score we use here.

## The situation

Somebody is about to leave the company and wants to take the customer list along. You'd like to know the same day, so you write the rule everyone writes first:

```SQL
CloudAppEvents
| where ActionType == "FileDownloaded"
| summarize Files = count() by AccountId, Day = bin(Timestamp, 1d)
| where Files >= 100
| summarize DaysFlagged = count(), MostFiles = max(Files) by AccountId
| order by DaysFlagged desc
```

| AccountId | DaysFlagged | MostFiles |
| --- | ---: | ---: |
| ava.quintero@contoso.com | 21 | 409 |
| felix.joshi@contoso.com | 6 | 144 |
| hana.ellison@contoso.com | 1 | 857 |

That's 28 alerts, and 21 of them are Ava, whose sync job fetches about 400 marketing images every weekday. By the third week nobody opens the alert.

A limit of 500 leaves only Hana, but you picked 500 because you had already seen the 857. If Hana had taken 300 files, 500 would have missed it, and 250 would have brought Ava back.

A single limit has to sit above your busiest harmless person, and **everyone quieter can steal up to the limit for free.** So give each person a limit worked out from their own days.

## When to use it

| Reach for | When | Security example |
| --- | --- | --- |
| `percentiles()` | You want to see how a number is spread out before you pick any limit | "What does a normal day of downloads look like here?" |
| Median and median absolute deviation, by person | Each user, device or service has its own normal, and you want sudden jumps | One account's downloads, one server's outbound data, one mailbox's sent mail |
| Average and `stdev()` | You have plenty of history and no extreme days in it | Comparing two calm weeks, or a value that only ever moves a little |
| `tdigest()` with `percentrank_tdigest()` | You want to say how unusual a value is in words an analyst understands | "Only 1 in 1,000 days here has this many downloads" |

### When not to use it

- **There is a real limit.** If policy says nobody exports more than 1,000 records, compare to 1,000. A baseline would only learn to accept people who break the policy.
- **Normal depends on the hour or the weekday.** The median mixes Tuesday noon with Sunday night. Use a seasonal baseline, which is [module 6](/courses/advanced-kql/06-seasonality-and-anomalies/).
- **The change is slow.** Felix is in that first table for a reason, and the method in this lesson doesn't catch him. That's [module 7](/courses/advanced-kql/07-slow-changes/).
- **The thing hardly ever happens.** If the usual day is zero, you don't need a spread. Look for the first time it happened, which is [module 4](/courses/advanced-kql/04-rare-and-first-seen/).

## How it works

You need two numbers for each person: what's **typical**, and how much their days **move around**.

For typical, use the **median**. Sort the days from quietest to busiest and take the one in the middle. In KQL that's `percentile(Files, 50)`: half of the days are at or below it.

For movement, use the **median absolute deviation** (MAD). Work out how far each day is from the median, ignore the direction, and take the median of those distances. If your days are 4, 5, 6, 5 and 857, the median is 5, the distances are 1, 0, 1, 0 and 852, and the MAD is 1. The 857 didn't get a vote.

The score then asks: how many of this person's usual wobbles is today away from their usual day?

{{< chart >}}
type: 'bar',
data: {"labels": ["Sun 1 Nov", "Mon 2 Nov", "Tue 3 Nov", "Wed 4 Nov", "Thu 5 Nov", "Fri 6 Nov", "Sat 7 Nov", "Sun 8 Nov", "Mon 9 Nov", "Tue 10 Nov", "Wed 11 Nov", "Thu 12 Nov", "Fri 13 Nov", "Sat 14 Nov", "Sun 15 Nov", "Mon 16 Nov", "Tue 17 Nov", "Wed 18 Nov", "Thu 19 Nov", "Fri 20 Nov", "Sat 21 Nov", "Sun 22 Nov", "Mon 23 Nov", "Tue 24 Nov", "Wed 25 Nov", "Thu 26 Nov", "Fri 27 Nov", "Sat 28 Nov", "Sun 29 Nov", "Mon 30 Nov"], "datasets": [{"type": "line", "label": "Ava", "data": [1, 402, 405, 404, 403, 402, 0, 1, 405, 405, 405, 406, 409, 0, 0, 407, 405, 404, 408, 405, 2, 0, 401, 404, 404, 404, 402, 0, 0, 405], "borderColor": "#8a8a8a", "backgroundColor": "#8a8a8a", "borderWidth": 2, "pointRadius": 0, "order": 1}, {"type": "line", "label": "Felix", "data": [4, 9, 4, 15, 24, 29, 3, 0, 39, 45, 47, 54, 58, 1, 2, 74, 79, 83, 88, 96, 1, 0, 105, 111, 121, 118, 123, 0, 0, 144], "borderColor": "#257de0", "backgroundColor": "#257de0", "borderWidth": 2, "pointRadius": 0, "order": 1}, {"type": "line", "label": "Hana", "data": [1, 7, 8, 2, 3, 6, 1, 0, 6, 9, 9, 857, 5, 0, 0, 3, 5, 4, 7, 6, 0, 0, 5, 9, 5, 5, 4, 0, 1, 4], "borderColor": "#f47230", "backgroundColor": "#f47230", "borderWidth": 2, "pointRadius": 0, "order": 1}]},
options: {
  animation: false,
  interaction: { mode: 'index', intersect: false },
  plugins: { title: { display: true, color: document.documentElement.classList.contains('dark') ? '#d4d4d4' : '#525252', text: "Files downloaded per day by three people (UTC)" }, legend: { labels: { color: document.documentElement.classList.contains('dark') ? '#d4d4d4' : '#525252' } }, tooltip: { filter: (item) => item.raw !== null } },
  scales: {
    x: { grid: { display: false }, ticks: { color: document.documentElement.classList.contains('dark') ? '#d4d4d4' : '#525252', autoSkip: false, maxRotation: 0, callback: (value) => ({"0": "1 Nov", "3": "4 Nov", "6": "7 Nov", "9": "10 Nov", "12": "13 Nov", "15": "16 Nov", "18": "19 Nov", "21": "22 Nov", "24": "25 Nov", "27": "28 Nov"})[value] ?? null } },
    y: { grid: { color: document.documentElement.classList.contains('dark') ? '#404040' : '#e5e5e5' }, ticks: { color: document.documentElement.classList.contains('dark') ? '#d4d4d4' : '#525252' }, beginAtZero: true, max: 900 }
  }
}
{{< /chart >}}

<p class="text-sm text-neutral">Files downloaded per day in November by three people. Ava downloads about 400 every weekday. Felix climbs from about 5 to 144. Hana stays below 10 and jumps to 857 on 12 November.</p>

Ava is high and steady, so for Ava 409 is an ordinary Friday. Hana is low and steady, so for Hana 857 is absurd.

## Build it step by step

### Step 1: Look before you measure

```SQL
CloudAppEvents
| where ActionType == "FileDownloaded"
| summarize Files = count() by AccountId, Day = bin(Timestamp, 1d)
| summarize PersonDays = count(), percentiles(Files, 5, 50, 95, 99), Highest = max(Files)
```

| PersonDays | percentile_Files_5 | percentile_Files_50 | percentile_Files_95 | percentile_Files_99 | Highest |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 26365 | 1 | 6 | 13 | 21 | 857 |

One row per person per day gives 26,365 of them. Half have six downloads or fewer, and 99% have 21 or fewer. So 100 files in a day is already far out, and you know that before writing any detection.

### Step 2: Give each person an average, and watch it struggle

The textbook score is called a **z-score**: how many standard deviations a value is from the average. The **standard deviation** is a typical distance from the average, with big distances counted extra heavily. Over 3 is the usual alarm.

```SQL
let Daily = materialize(
    CloudAppEvents
    | where ActionType == "FileDownloaded"
    | summarize Files = count() by AccountId, Day = bin(Timestamp, 1d));
Daily
| lookup kind=inner (Daily | summarize Average = avg(Files), Deviation = stdev(Files), Days = count() by AccountId) on AccountId
| extend ZScore = (Files - Average) / Deviation
| where ZScore > 3
| top 4 by ZScore
| project AccountId, Day, Files, Average = round(Average, 1), Deviation = round(Deviation, 1), ZScore = round(ZScore, 1), Days
```

| AccountId | Day | Files | Average | Deviation | ZScore | Days |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| hana.ellison@contoso.com | 12 Nov | 857 | 40.5 | 173.9 | 4.7 | 24 |
| zane.nash@contoso.com | 13 Nov | 17 | 4.9 | 3.6 | 3.4 | 27 |
| grace.sato@contoso.com | 24 Nov | 19 | 5.6 | 4.0 | 3.3 | 25 |
| zane.drake@contoso.com | 4 Nov | 17 | 4.7 | 3.8 | 3.3 | 26 |

`lookup` is a `join` made for adding columns from a small table to a big one: the small table goes on the right, and the key column isn't repeated in the result.

Hana is on top, so it works. But look at how close it is. **857 files scores 4.7, and 17 files scores 3.4.** Without `top`, you get 20 people.

Hana's average is 40.5 files a day, which isn't true of any day Hana ever had. The one huge day pulled the average up, stretched the deviation to 173.9, and was then measured with that same stretched ruler.

With a short history it gets worse. Add `and Timestamp between (datetime(2026-11-03) .. datetime(2026-11-12 23:59:59))` to the first filter, so there are only ten days to learn from. Now the query returns **zero rows**.

That's arithmetic. A single value among `n` can never score higher than `(n - 1) / sqrt(n)` with this method. Hana downloaded something on nine of those ten days, so the ceiling is 2.7, and that's exactly what 857 files score. Hana could have downloaded the entire internet and stayed under 3.

### Step 3: Swap in the median

The same shape with the two sturdier numbers. The spread depends on the median, so it takes two rounds of `summarize`:

```SQL
let Daily = materialize(
    CloudAppEvents
    | where ActionType == "FileDownloaded"
    | summarize Files = count() by AccountId, Day = bin(Timestamp, 1d));
let Distances = Daily
    | lookup kind=inner (Daily | summarize Typical = percentile(Files, 50) by AccountId) on AccountId;
let Normal = Distances
    | summarize Spread = percentile(abs(Files - Typical), 50) by AccountId;
Distances
| lookup kind=inner Normal on AccountId
| extend Score = round(0.6745 * (Files - Typical) / Spread, 1)
| where Score > 3.5
| top 3 by Score
```

| AccountId | Day | Files | Typical | Spread | Score |
| --- | --- | ---: | ---: | ---: | ---: |
| hana.ellison@contoso.com | 12 Nov | 857 | 5 | 2 | 287.3 |
| dina.singh@contoso.com | 18 Nov | 15 | 4 | 1 | 7.4 |
| derek.xiong@contoso.com | 16 Nov | 13 | 4 | 1 | 6.1 |

Now 857 files scores 287 and the runner-up scores 7. On the ten-day version, Hana still scores 191. (To see it, change `top 3` to `top 25`. 21 scores of `Infinity` come first, and step 4 deals with those.)

The `0.6745` puts the score on the same scale as a z-score for data that follows a bell curve, and 3.5 is a common cutoff for it. Ava's busiest day scores 3.4 and stays quiet.

Remove the `top` line, though, and this query returns **62 days from 51 people**. That's more than the z-score did. Most of them usually open four files and one day opened thirteen. That is unusual, and nobody cares.

### Step 4: Ask for unusual and big

A score has no idea what a file is worth. You do. Add a minimum, and deal with the case where the spread is zero:

```SQL
let Daily = materialize(
    CloudAppEvents
    | where ActionType == "FileDownloaded"
    | summarize Files = count() by AccountId, Day = bin(Timestamp, 1d));
let Distances = Daily
    | lookup kind=inner (Daily | summarize Typical = percentile(Files, 50) by AccountId) on AccountId;
let Normal = Distances
    | summarize Spread = percentile(abs(Files - Typical), 50), Days = count() by AccountId;
Distances
| lookup kind=inner Normal on AccountId
| extend Score = round(0.6745 * (Files - Typical) / max_of(Spread, 1), 1)
| where Score > 3.5 and Files - Typical >= 50
| project AccountId, Day, Files, Typical, Spread, Score, Days
```

| AccountId | Day | Files | Typical | Spread | Score | Days |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| hana.ellison@contoso.com | 12 Nov | 857 | 5 | 2 | 287.3 | 24 |

One row out of 26,365. This is what each version flagged:

| Rule | Days flagged | People flagged |
| --- | ---: | ---: |
| 100 files or more | 28 | 3 |
| Z-score over 3 | 20 | 20 |
| Median score over 3.5 | 62 | 51 |
| Median score over 3.5, and at least 50 files more than usual | 1 | 1 |

In this lab the z-score with the same minimum also ends up with Hana alone, thanks to a full month of history. The median version still works on day ten.

**What is `max_of(Spread, 1)` doing there?** It uses 1 when the spread is smaller. If at least half of someone's days are exactly their usual number, their spread is 0, and you divide by zero. Kusto doesn't complain. It returns `Infinity`, or `NaN` ("not a number") when the top is zero too. Over the full month nobody in the lab has a spread of 0. Over a single week, 6 to 12 November, 71 people do, and 64 of them get a day with an infinite score. Infinity is greater than 3.5, so that's an alert.

### Step 5: Say it in words

"Score 287" means nothing to the person who gets the ticket. "The highest of 26,365 days" does.

`tdigest()` squeezes a whole distribution into one small value, and `percentrank_tdigest()` estimates where a number ranks in it, as a percentage. `mv-expand` turns the list of four test values into four rows:

```SQL
CloudAppEvents
| where ActionType == "FileDownloaded"
| summarize Files = count() by AccountId, Day = bin(Timestamp, 1d)
| summarize Digest = tdigest(Files)
| mv-expand Files = dynamic([10, 21, 100, 857]) to typeof(long)
| project Files, PercentRank = round(percentrank_tdigest(Digest, Files), 2)
```

| Files | PercentRank |
| ---: | ---: |
| 10 | 83.6 |
| 21 | 98.93 |
| 100 | 99.89 |
| 857 | 100 |

So a day with 100 downloads is about a 1 in 1,000 event in this company. The result is an estimate, and it's most accurate at the two ends, which is where you'll be looking.

Don't read it as "at or below". Whole numbers tie a lot: exactly 87.8% of the days have 10 files or fewer, and 83.3% have fewer than 10. The rank lands near the lower figure. If you need the exact share, count it with `countif(Files <= 10)`.

Use a rank to **explain** an alert, not to **raise** one. If you rank each person against their own days and flag everything at 100%, you flag 767 of the 1,000 people, because nearly everybody has one busiest day.

### Step 6: Find out what was taken

```SQL
CloudAppEvents
| where AccountId == "hana.ellison@contoso.com" and ActionType == "FileDownloaded"
| extend Folder = extract("^(.*)/", 1, ObjectName)
| summarize Files = count(), Different = dcount(ObjectName), First = min(Timestamp), Last = max(Timestamp), IPs = make_set(IPAddress) by Folder
| order by Files desc
```

| Folder | Files | Different | First | Last | IPs |
| --- | ---: | ---: | --- | --- | --- |
| /sites/Sales/Shared Documents/Customers | 850 | 850 | 12 Nov 14:03 | 12 Nov 15:32 | 203.0.113.20 |
| /sites/Sales/Shared Documents | 122 | 100 | 1 Nov 13:22 | 30 Nov 11:10 | 203.0.113.20, 198.18.100.234 |

850 different customer files in an hour and a half, from a folder Hana's account didn't download from on any other day in the data. The address is the London office, and it's Hana's usual browser.

So this doesn't look like a stolen account. It could be someone leaving with the customer list, or someone whose manager asked for an offline copy. The logs can't tell you which, so talk to HR and the manager before you talk to Hana.

## Tune it

- **The minimum is the setting that matters.** Lowering it to 20 still gives the same single row, and lowering it to 10 gives 14 rows. Moving the score from 3.5 to 5 changes nothing here. Pick it by asking how many files you'd want to know about.
- **Ask for enough days.** With three days of history, the middle one is just a Tuesday. Ten active days is a sensible start.
- **People with no history.** A dormant account that suddenly downloads 900 files has no baseline to compare with, and a lazy `join` drops it without telling you. The production version treats those accounts as "usually zero".
- **Weekends.** Ava downloads one or two files on a weekend day. There are 21 weekdays and only three quiet days, so the median holds. If someone works half their days, their spread gets wide and the rule goes soft. In that case, build separate baselines for weekdays and weekends.
- **Patient thieves.** Felix's busiest day has 144 files and scores 1.6, because Felix's whole month keeps moving. No setting in this lesson fixes that.

## Take it to production

`CloudAppEvents` is in advanced hunting if you use Microsoft Defender for Cloud Apps with the Microsoft 365 connector turned on.

```SQL
let Daily = materialize(
    CloudAppEvents
    | where Timestamp > ago(30d)
    | where ActionType in ("FileDownloaded", "FileSyncDownloadedFull") and isnotempty(AccountObjectId)
    | summarize Files = count(), arg_max(Timestamp, ReportId, AccountDisplayName) by AccountObjectId, DaysAgo = toint((now() - Timestamp) / 1d));
let Distances = Daily
    | where DaysAgo > 0
    | join kind=inner (Daily | where DaysAgo > 0 | summarize Typical = percentile(Files, 50) by AccountObjectId) on AccountObjectId;
let Normal = Distances
    | summarize Typical = take_any(Typical), Spread = percentile(abs(Files - Typical), 50), Days = count() by AccountObjectId;
Daily
| where DaysAgo == 0
| join kind=leftouter Normal on AccountObjectId
| extend Days = coalesce(Days, 0)
| extend Typical = iff(Days < 10, 0, Typical), Spread = iff(Days < 10, 1, max_of(Spread, 1))
| extend Score = round(0.6745 * (Files - Typical) / Spread, 1)
| where Score > 3.5 and Files - Typical >= 50
| project Timestamp, ReportId, AccountObjectId, AccountDisplayName, Files, Typical, Score, Days
```

What changed from the lab version:

- **Today isn't part of its own baseline.** `DaysAgo` counts back in blocks of 24 hours from the moment the rule runs. Block 0 can alert, and blocks 1 to 29 are the history.
- **Quiet accounts count as zero.** With fewer than 10 active days, the usual day is treated as 0 files. `coalesce(Days, 0)` returns 0 for accounts with no history at all. New starters will show up here in their first two weeks if they download a lot, so use `Days` when you triage. The same goes for everyone if you've only just started collecting: in the lab, Ava was flagged until there were 10 days of history.
- **It includes the sync app.** Microsoft logs a normal download as `FileDownloaded` and a download by the OneDrive sync app as `FileSyncDownloadedFull`. A new laptop produces plenty of the second kind. If that drowns you, use two rules.
- `arg_max(Timestamp, ReportId, ...)` returns both values from the same event, as Microsoft recommends for custom detections.

Schedule it every 24 hours ([why, and what to do about late events](/courses/advanced-kql/01-toscalar-and-materialize/#take-it-to-production)).

Before you build it, check what you already have. Defender for Cloud Apps has a built-in detection for unusual file downloads by a user, which also learns from past behavior. Write your own when you want to choose the minimum, the folder or the people, or need to explain exactly why it fired.

## Your turn

Someone who knows about this rule will stay just under it.

1. For each account, how many files could they download in one day before the step 4 rule fires? The rule needs both the score and the minimum, so take the higher of the two limits.
2. Who has the biggest gap, and what would you do about it?

<details>
<summary>Show the answer</summary>

Turn the score around to get the number of files where it crosses 3.5: `Typical + 3.5 * Spread / 0.6745`.

```SQL
let Daily = materialize(
    CloudAppEvents
    | where ActionType == "FileDownloaded"
    | summarize Files = count() by AccountId, Day = bin(Timestamp, 1d));
let Distances = Daily
    | lookup kind=inner (Daily | summarize Typical = percentile(Files, 50) by AccountId) on AccountId;
Distances
| summarize Typical = take_any(Typical), Spread = percentile(abs(Files - Typical), 50) by AccountId
| extend Limit = round(max_of(Typical + 3.5 * max_of(Spread, 1) / 0.6745, Typical + 50.0))
| top 4 by Limit
```

| AccountId | Typical | Spread | Limit |
| --- | ---: | ---: | ---: |
| ava.quintero@contoso.com | 404 | 1 | 454 |
| felix.joshi@contoso.com | 47 | 41 | 260 |
| liam.hayes@contoso.com | 45 | 11 | 102 |
| cody.singh@contoso.com | 30 | 7 | 80 |

For the middle account in the company the limit is 55. Only seven people can go over 70.

Ava is the gap. An attacker with Ava's account could take about 50 extra files a day, or skip the sync and take 400 files that matter. Counting can't catch the second one. **Look at the folder instead:** the sync only ever reads `/sites/Marketing/Brand Assets`, so a new folder is worth more than any number. Finding new things is [module 4](/courses/advanced-kql/04-rare-and-first-seen/).

Felix comes second because a steady climb looks like a wide spread. [Module 7](/courses/advanced-kql/07-slow-changes/) deals with that.

</details>

## Read more

- [percentile() and percentiles()](https://learn.microsoft.com/kusto/query/percentiles-aggregation-function), [stdev()](https://learn.microsoft.com/kusto/query/stdev-aggregation-function), [tdigest()](https://learn.microsoft.com/kusto/query/tdigest-aggregation-function) and [percentrank_tdigest()](https://learn.microsoft.com/kusto/query/percentrank-tdigest-function) on Microsoft Learn
- [Audit log activities](https://learn.microsoft.com/purview/audit-log-activities), for the difference between a download and a sync
- [Investigate anomaly detection alerts](https://learn.microsoft.com/defender-cloud-apps/investigate-anomaly-alerts), including the built-in unusual file download alert

---

This page and its files are on [GitHub](https://github.com/AttacktheSOC/advanced-kql-for-security/tree/main/lessons/02-what-normal-looks-like).
