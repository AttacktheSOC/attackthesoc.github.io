+++
title = "Module 7: Catching the patient thief with series_fit_line()"
description = "Fit a line to every user's downloads and find the theft that never triggers a spike."
weight = 70
tags = ["KQL", "Advanced KQL"]
authors = ["Dylan Tenebruso"]
showTableOfContents = true
showDate = false
invertPagination = true
summary = "Fit a line to every user's downloads and find the theft that never triggers a spike."
draft = false
+++

- **You'll find:** an engineer who downloads a few more files every workday and never has one bad day.
- **Functions:** `series_fit_line()`, `series_fit_2lines()`, `mv-apply`, `array_slice()`
- **Table:** `CloudAppEvents`
- **Before you start:** [set up your lab](/courses/advanced-kql/setup/). [Module 5](/courses/advanced-kql/05-time-as-a-series/) explains `make-series` and `mv-expand`.

## The situation

Someone is leaving the company and would like to take the design documents along. They've heard of bulk download alerts, so they start small and take a little more each day.

The bulk download rule in [module 2](/courses/advanced-kql/02-what-normal-looks-like/) flags anyone with 100 files or more in a day. It gave 28 alerts for the month: 21 for Ava, who syncs about 400 marketing files every weekday, one for Hana, who had a single huge day, and six for Felix.

Felix is the one we're after here, and the rule's first alert came on 23 November. By the end of that day Felix had downloaded 849 files on workdays. If Felix had stopped at 99 a day, the rule would never have noticed.

The seasonal anomaly function from [module 6](/courses/advanced-kql/06-seasonality-and-anomalies/) doesn't help either. Run on Felix's daily counts with a weekly rhythm and a threshold of 3, it flags nothing. No single day is strange when you compare it to the days around it.

What's strange is the **direction**. So measure that.

## When to use it

| Reach for | When | Security example |
| --- | --- | --- |
| `series_fit_line()` | You suspect a steady rise or fall, and want its speed and how steady it is | Slow data theft, a service account that touches a few more servers each day |
| `series_fit_2lines()` | Things were flat and then changed, and you want to know when | "When did this start?" during an investigation |
| `array_slice()` | You only want the most recent part of a series | The last 10 workdays, so that old quiet weeks don't hide a new climb |

### When not to use it

- **It happened in one day.** A line is a poor tool for a spike. Compare each person to their own typical day instead, as in [module 2](/courses/advanced-kql/02-what-normal-looks-like/).
- **You only want "more than last month".** Two `countif()`s and a division will do. On this data, "at least 50 files in the last full week, and at least double the first week" finds Felix and nobody else. It gets fooled by spikes, though: run it on week 2 against week 1, and Hana is on the list too.
- **You have fewer than about 10 points.** Short series look like trends all the time. There are numbers for this below.
- **The activity is very low.** Going from one file a day to three is a trend, but not one you want to be paged for.

## How it works

`series_fit_line()` draws the straight line that passes as close as possible to all your points. This method is called linear regression. It gives back several numbers, and these are the ones you need:

- **Slope** is how much the line rises at each step. With daily bins, a slope of 6.7 means 6.7 more files each day.
- **R-squared** says how well the line describes the points, from 0 to 1. At 1, every point sits on the line. At 0, the line tells you nothing that the average didn't.
- **Intercept** (Microsoft's page calls it the interception) is where the line starts: its height one step before the first point. You won't need it to find people, only to work out afterwards what happened.

A detection needs the first two together. Slope without R-squared can be one wild day tilting the line. R-squared without slope can be a very tidy rise from 3 files to 5.

{{< chart >}}
type: 'bar',
data: {"labels": ["2 Nov", "3 Nov", "4 Nov", "5 Nov", "6 Nov", "9 Nov", "10 Nov", "11 Nov", "12 Nov", "13 Nov", "16 Nov", "17 Nov", "18 Nov", "19 Nov", "20 Nov", "23 Nov", "24 Nov", "25 Nov", "26 Nov", "27 Nov", "30 Nov"], "datasets": [{"label": "Files", "data": [9, 4, 15, 24, 29, 39, 45, 47, 54, 58, 74, 79, 83, 88, 96, 105, 111, 121, 118, 123, 144], "backgroundColor": "#257de0", "borderWidth": 0, "grouped": false, "barPercentage": 0.9, "categoryPercentage": 1, "order": 2}, {"type": "line", "label": "Fitted line", "data": [2.9, 9.6, 16.3, 23.0, 29.7, 36.4, 43.0, 49.7, 56.4, 63.1, 69.8, 76.5, 83.2, 89.9, 96.6, 103.3, 110.0, 116.6, 123.3, 130.0, 136.7], "borderColor": "#f47230", "backgroundColor": "#f47230", "borderWidth": 2, "pointRadius": 0, "order": 1}]},
options: {
  animation: false,
  interaction: { mode: 'index', intersect: false },
  plugins: { title: { display: true, color: document.documentElement.classList.contains('dark') ? '#d4d4d4' : '#525252', text: "Files downloaded by Felix, per workday (UTC)" }, legend: { labels: { color: document.documentElement.classList.contains('dark') ? '#d4d4d4' : '#525252' } }, tooltip: { filter: (item) => item.raw !== null } },
  scales: {
    x: { grid: { display: false }, ticks: { color: document.documentElement.classList.contains('dark') ? '#d4d4d4' : '#525252', autoSkip: false, maxRotation: 0, callback: (value) => ({"0": "2 Nov", "2": "4 Nov", "4": "6 Nov", "6": "10 Nov", "8": "12 Nov", "10": "16 Nov", "12": "18 Nov", "14": "20 Nov", "16": "24 Nov", "18": "26 Nov", "20": "30 Nov"})[value] ?? null } },
    y: { grid: { color: document.documentElement.classList.contains('dark') ? '#404040' : '#e5e5e5' }, ticks: { color: document.documentElement.classList.contains('dark') ? '#d4d4d4' : '#525252' }, beginAtZero: true, max: 160 }
  }
}
{{< /chart >}}

<p class="text-sm text-neutral">Files downloaded by Felix on each workday from 2 to 30 November, with the fitted line. The bars climb from 9 to 144 and stay close to the line, which rises by 6.7 files a workday.</p>

No bar on this chart would worry you alone. The line would.

## Build it step by step

### Step 1: Fit a line, and get a weak answer

```SQL
CloudAppEvents
| where ActionType == "FileDownloaded"
| make-series Files = count() default = 0 on Timestamp from datetime(2026-11-01) to datetime(2026-12-01) step 1d by AccountId
| extend (RSquare, Slope) = series_fit_line(Files)
| where AccountId in ("felix.joshi@contoso.com", "hana.ellison@contoso.com", "ava.quintero@contoso.com")
| project AccountId, RSquare = round(RSquare, 3), Slope = round(Slope, 1)
```

| AccountId | RSquare | Slope |
| --- | ---: | ---: |
| felix.joshi@contoso.com | 0.312 | 3.0 |
| ava.quintero@contoso.com | 0.002 | -1.0 |
| hana.ellison@contoso.com | 0.006 | -1.4 |

Felix has the only real slope, but an R-squared of 0.31 isn't convincing. The line is trying to explain weekends. Felix downloads almost nothing on a Saturday, so the chart looks like a comb, and no line fits a comb.

### Step 2: Remove the weekends, properly

The obvious fix is to drop weekends with a `where` before `make-series`. Try it:

```SQL
CloudAppEvents
| where ActionType == "FileDownloaded" and AccountId == "felix.joshi@contoso.com"
| where dayofweek(Timestamp) between (1d .. 5d)
| make-series Files = count() default = 0 on Timestamp from datetime(2026-11-01) to datetime(2026-12-01) step 1d
| extend (RSquare, Slope) = series_fit_line(Files)
| project RSquare = round(RSquare, 3), Slope = round(Slope, 1), Files
```

| RSquare | Slope | Files |
| ---: | ---: | --- |
| 0.315 | 3.0 | [0, 9, 4, 15, 24, 29, 0, 0, 39, 45, 47, 54, 58, 0, 0, 74, ...] |

It barely moved. Look at the list: the weekends are **still there**, as zeros. `make-series` saw missing days and filled them in, which is exactly what module 5 praised it for.

You have to take them out after the series exists. `mv-apply` opens each person's list, lets you filter it, and `make_list()` packs it up again:

```SQL
CloudAppEvents
| where ActionType == "FileDownloaded"
| make-series Files = count() default = 0 on Timestamp from datetime(2026-11-01) to datetime(2026-12-01) step 1d by AccountId
| mv-apply Timestamp to typeof(datetime), Files to typeof(long) on (
    where dayofweek(Timestamp) between (1d .. 5d)
    | order by Timestamp asc
    | summarize Files = make_list(Files))
| extend (RSquare, Slope) = series_fit_line(Files)
| where AccountId in ("felix.joshi@contoso.com", "hana.ellison@contoso.com", "ava.quintero@contoso.com")
| project AccountId, RSquare = round(RSquare, 3), Slope = round(Slope, 1)
```

| AccountId | RSquare | Slope |
| --- | ---: | ---: |
| felix.joshi@contoso.com | 0.991 | 6.7 |
| ava.quintero@contoso.com | 0.000 | 0.0 |
| hana.ellison@contoso.com | 0.006 | -2.3 |

Same person, same files, and R-squared went from 0.31 to 0.99. Ava is high but flat, so that slope is zero. Hana has one giant spike, and no line explains it.

`dayofweek()` returns the time since Sunday, so `1d` is Monday and `5d` is Friday. The `order by` matters too: Microsoft says that the order inside `make_list()` is undefined if its input isn't sorted, and a line through shuffled days is worthless.

### Step 3: Look at everyone, and at the last 10 workdays

You want this rule to fire early, so ask about recent days only. `array_slice(Files, -10, -1)` takes the last 10 values. Negative positions count from the end, and both ends are included:

```SQL
CloudAppEvents
| where ActionType == "FileDownloaded"
| make-series Files = count() default = 0 on Timestamp from datetime(2026-11-01) to datetime(2026-12-01) step 1d by AccountId
| mv-apply Timestamp to typeof(datetime), Files to typeof(long) on (
    where dayofweek(Timestamp) between (1d .. 5d)
    | order by Timestamp asc
    | summarize Files = make_list(Files))
| extend Recent = array_slice(Files, -10, -1)
| extend (RSquare, Slope) = series_fit_line(Recent)
| where RSquare >= 0.8 and Slope >= 2
| project AccountId, RSquare = round(RSquare, 2), Slope = round(Slope, 1), RecentFiles = toint(array_sum(Recent)), Recent
```

| AccountId | RSquare | Slope | RecentFiles | Recent |
| --- | ---: | ---: | ---: | --- |
| felix.joshi@contoso.com | 0.96 | 6.6 | 1,068 | [79, 83, 88, 96, 105, 111, 121, 118, 123, 144] |

One person out of 1,000.

### Step 4: Test it against the past

A rule that works on the last day of the month is nice. Would it have worked earlier? You can replay it. Take every stretch of 10 workdays in the month, run the same test on each, and see who would have been flagged. There are 21 workdays, so the last day of a stretch can be at position 9 to 20, counted from 0. `range()` makes that list, and `mv-expand` gives each person one row for each stretch:

```SQL
let Workdays = materialize(
    CloudAppEvents
    | where ActionType == "FileDownloaded"
    | make-series Files = count() default = 0 on Timestamp from datetime(2026-11-01) to datetime(2026-12-01) step 1d by AccountId
    | mv-apply Timestamp to typeof(datetime), Files to typeof(long) on (
        where dayofweek(Timestamp) between (1d .. 5d)
        | order by Timestamp asc
        | summarize Files = make_list(Files), Days = make_list(Timestamp)));
Workdays
| extend LastDay = range(9, 20, 1)
| mv-expand LastDay to typeof(int)
| extend Day = todatetime(Days[LastDay]), Recent = array_slice(Files, LastDay - 9, LastDay)
| extend (RSquare, Slope) = series_fit_line(Recent)
| summarize SlopeOnly = countif(Slope >= 2), RSquareOnly = countif(RSquare >= 0.5 and Slope > 0), Both = countif(RSquare >= 0.8 and Slope >= 2), Who = make_set_if(AccountId, RSquare >= 0.8 and Slope >= 2) by Day
| order by Day asc
```

| Day | SlopeOnly | RSquareOnly | Both | Who |
| --- | ---: | ---: | ---: | --- |
| 13 Nov | 2 | 13 | 1 | felix.joshi@contoso.com |
| 16 Nov | 2 | 17 | 1 | felix.joshi@contoso.com |
| ... | | | | |
| 19 Nov | 1 | 18 | 1 | felix.joshi@contoso.com |
| 20 Nov | 1 | 23 | 1 | felix.joshi@contoso.com |
| ... | | | | |
| 30 Nov | 1 | 10 | 1 | felix.joshi@contoso.com |

That's five of the 12 days, and the others look the same. Felix is counted in every column, so 1 is the perfect score. Read them from left to right:

- **Slope alone** also flags a second person on the first four days. That's Hana, whose spike drags the end of the line up.
- **R-squared alone**, even at a soft 0.5, flags up to 23 people on a day. With 1,000 people and only 10 points each, some will climb neatly by luck. Of the 129 innocent flags in that column, 119 were for climbs of less than one file a day.
- **Both together** flag Felix on all 12 days, and nobody else on any of them.

The first day with 10 workdays of data is 13 November, so the rule would have fired once that day was over. Felix had taken 324 files by then, compared to 849 by the end of the day when the "100 a day" rule woke up.

### Step 5: Check what was taken

```SQL
CloudAppEvents
| where ActionType == "FileDownloaded" and AccountId == "felix.joshi@contoso.com"
| summarize Files = count(), DifferentFiles = dcount(ObjectName), Days = dcount(bin(Timestamp, 1d)) by Site = tostring(split(ObjectName, "/")[2]), CountryCode, UserAgent
```

| Site | CountryCode | UserAgent | Files | DifferentFiles | Days |
| --- | --- | --- | ---: | ---: | ---: |
| Engineering | US | Mozilla/5.0 ... Edg/139 ... | 1,477 | 1,252 | 26 |

It's all from Felix's own department, from the usual country and with an ordinary browser. So a rule about strange places or unusual tools has nothing to work with. The trend is the only thing that's off, and it could still be innocent.

The lab has no innocent climber in it, so don't read "no false positives" as a promise. In your company you'll meet new hires, people who are moving a project to a new home, and finance at the end of a quarter. The query tells you who to ask about. Whether the person has resigned isn't in the logs.

### Step 6: Find out when it started

`series_fit_2lines()` splits the series at the point where two lines fit best, and tells you where. That's what you want when a flat stretch comes before the climb. Our data has hardly any days from before Felix's climb, so to see it work, here are the first nine workdays with 12 made-up quiet days in front:

```SQL
print Files = dynamic([6, 4, 9, 7, 5, 8, 3, 6, 7, 5, 8, 4, 9, 4, 15, 24, 29, 39, 45, 47, 54])
| extend (OneLine, OneSlope) = series_fit_line(Files)
| extend (TwoLines, SplitAt, Variance, ResidualVariance, Fit, RightRSquare, RightSlope) = series_fit_2lines(Files)
| project OneLine = round(OneLine, 2), OneSlope = round(OneSlope, 1), TwoLines = round(TwoLines, 2), SplitAt, RightSlope = round(RightSlope, 1)
```

| OneLine | OneSlope | TwoLines | SplitAt | RightSlope |
| ---: | ---: | ---: | ---: | ---: |
| 0.65 | 2.1 | 0.99 | 14 | 6.4 |

`OneLine` and `TwoLines` are the R-squared of each fit, and `RightSlope` is the slope after the split.

- **Old quiet days ruin the single line.** Its R-squared drops to 0.65, which is below our cutoff of 0.8. That's the reason for looking at the last 10 workdays instead of the whole month.
- **Two lines find the bend.** The split is at position 14, counted from 0. That's the day with 15 files, where the flat stretch ends.

Use it to investigate, not to detect.

## Tune it

- **R-squared of 0.8.** Real people are messier than Felix, so try 0.7 if you get nothing. The replay in step 4 shows you what each setting costs.
- **Slope of 2.** This is in files per day, so it depends on your company. For very busy accounts, divide it by the average of the same 10 days.
- **The number of days.** With only the first 5 workdays of this month, an R-squared of 0.5 and a slope of 1 flagged 75 innocent people. With 10 days it was none, and never more than 4 in any later stretch of 10.
- **Holidays.** An empty Thursday puts a dent in the line. Remove your public holidays in the same place as the weekends.
- **Workdays are in UTC.** Friday evening in Denver is Saturday in UTC. It doesn't matter here. For Singapore or California, consider shifting the timestamps first.
- **Vacations and new starters.** Zeros at the start of the window make a climb out of nothing. When we ran the production query with a window whose first two workdays had no data, it flagged two ordinary people next to Felix, both with a slope of 2.5. With four empty workdays it was ten. Look at `Recent` when you triage: a list that starts with zeros and then sits still isn't a trend.
- **Leveling off.** Someone who climbs to 80 files a day and stays there stops being a trend after two weeks, so keep a volume rule as well.

## Take it to production

```SQL
let End = startofday(now());
let Start = End - 21d;
let Downloads = materialize(
    CloudAppEvents
    | where Timestamp >= Start and Timestamp < End
    | where ActionType == "FileDownloaded" and isnotempty(AccountObjectId)
    | project Timestamp, ReportId, AccountObjectId, AccountDisplayName, ObjectName);
let Climbing = Downloads
    | make-series Files = count() default = 0 on Timestamp from Start to End step 1d by AccountObjectId
    | mv-apply Timestamp to typeof(datetime), Files to typeof(long) on (
        where dayofweek(Timestamp) between (1d .. 5d)
        | order by Timestamp asc
        | summarize Files = make_list(Files))
    | extend Recent = array_slice(Files, -10, -1)
    | extend (RSquare, Slope) = series_fit_line(Recent)
    | where RSquare >= 0.8 and Slope >= 2
    | project AccountObjectId, RSquare = round(RSquare, 2), Slope = round(Slope, 1), RecentFiles = toint(array_sum(Recent)), Recent;
Downloads
| where dayofweek(End - 1d) between (1d .. 5d) and Timestamp >= End - 1d
| summarize arg_max(Timestamp, ReportId, AccountDisplayName), DifferentFiles = dcount(ObjectName) by AccountObjectId
| join kind=inner Climbing on AccountObjectId
| project-away AccountObjectId1
```

What changed from the lab version:

- It looks at the last three weeks, which is enough for 10 workdays, and only at complete days. Today isn't over, and half a day at the end of the list bends the line down.
- It only alerts after a workday, for people who downloaded something that day. Without that, Friday's finding would come back on Sunday and Monday.
- `arg_max()` adds `Timestamp` and `ReportId` from the latest download, and `DifferentFiles` tells you whether it's many files or a few files many times.

Before you turn it on:

- **Schedule it every 24 hours** ([why](/courses/advanced-kql/01-toscalar-and-materialize/#take-it-to-production)). The rule judges the previous UTC day, so [late events](/courses/advanced-kql/01-toscalar-and-materialize/#take-it-to-production) matter most if it runs right after midnight UTC.
- **Decide about sync.** `FileDownloaded` is a user downloading a file from SharePoint or OneDrive. The OneDrive sync app logs `FileSyncDownloadedFull` instead. If you want both, fit a separate line for each, because one new sync can bury the trend you're after.
- **Expect to repeat yourself.** Felix would show up every workday until the climb stops or slows down. Close the first alert with a decision, or keep a list of people who are already being looked at.
- **Treat the result with care.** It names a colleague. Agree with HR and legal what happens next.

## Your turn

1. Run `series_fit_2lines()` on Felix's real workdays from step 2. Where does it put the split, and how much better is the fit than one line?
2. Do you believe that something changed on that day?
3. How else could you estimate the day it started, using only the results of `series_fit_line()`?

<details>
<summary>Show the answer</summary>

```SQL
CloudAppEvents
| where ActionType == "FileDownloaded" and AccountId == "felix.joshi@contoso.com"
| make-series Files = count() default = 0 on Timestamp from datetime(2026-11-01) to datetime(2026-12-01) step 1d
| mv-apply Timestamp to typeof(datetime), Files to typeof(long) on (
    where dayofweek(Timestamp) between (1d .. 5d)
    | order by Timestamp asc
    | summarize Files = make_list(Files), Days = make_list(Timestamp))
| extend (OneLine, Slope, Variance, ResidualVariance, StartsAt) = series_fit_line(Files)
| extend (TwoLines, SplitAt) = series_fit_2lines(Files)
| project OneLine = round(OneLine, 3), TwoLines = round(TwoLines, 3), SplitDay = todatetime(Days[toint(SplitAt)]), Slope = round(Slope, 1), StartsAt = round(StartsAt, 1)
```

| OneLine | TwoLines | SplitDay | Slope | StartsAt |
| ---: | ---: | --- | ---: | ---: |
| 0.991 | 0.994 | 27 Nov | 6.7 | -3.8 |

1. It splits at 27 November, the second to last workday, and R-squared goes from 0.991 to 0.994.
2. No. The right side has two points in it, and a line through two points is always perfect. The function has to split somewhere, so it always gives you an answer, and two lines nearly always fit at least as well as one. When the gain is this small, one line was enough.
3. Follow the line back to a normal day. `StartsAt` is the height of the line one step **before** the first point, because the function counts the points from 1. So the line is at -3.8 + 6.7 = 2.9 on 2 November, 9.6 on 3 November and 16.3 on 4 November. Felix had 9 and 4 files on the first two days, so 4 November is the first day when the line is clearly above that. That's when the climb began.

</details>

## Read more

- [series_fit_line()](https://learn.microsoft.com/kusto/query/series-fit-line-function), [series_fit_2lines()](https://learn.microsoft.com/kusto/query/series-fit-2lines-function), [mv-apply](https://learn.microsoft.com/kusto/query/mv-apply-operator) and [array_slice()](https://learn.microsoft.com/kusto/query/array-slice-function) on Microsoft Learn
- [Audit log activities](https://learn.microsoft.com/purview/audit-log-activities), for the difference between file downloads and sync

---

This page and its files are on [GitHub](https://github.com/AttacktheSOC/advanced-kql-for-security/tree/main/lessons/07-slow-changes).
