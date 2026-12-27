+++
title = "Module 8: Finding the malware that calls home on a schedule with prev() and percentiles()"
description = "Measure the gaps between connections and find the beacon in 12 million of them."
weight = 80
tags = ["KQL", "Advanced KQL"]
authors = ["Dylan Tenebruso"]
showTableOfContents = true
showDate = false
invertPagination = true
summary = "Measure the gaps between connections and find the beacon in 12 million of them."
draft = false
+++

- **You'll find:** an implant that calls its owner about every five minutes, from a single laptop. The pauses run from three to seven minutes, so it doesn't look like a clock.
- **Functions:** `prev()`, `percentiles()`, `series_periods_detect()`, `series_periods_validate()`
- **Table:** `DeviceNetworkEvents`
- **Before you start:** [set up your lab](/courses/advanced-kql/setup/). [Module 5](/courses/advanced-kql/05-time-as-a-series/) explains `make-series`, which you only need for step 5.

## The situation

Malware that's waiting for orders has to ask for them, so it connects to its owner again and again with a pause in between. That's called beaconing, and the regular pause gives it away.

So you look for connections with nearly the same gap every time. The usual measure is the standard deviation, which says how far values typically are from their average. This query covers one day, because the table has 12 million rows for the month:

```SQL
DeviceNetworkEvents
| where Timestamp between (datetime(2026-11-19) .. datetime(2026-11-20)) and RemoteIPType == "Public"
| order by DeviceName asc, RemoteUrl asc, InitiatingProcessFileName asc, Timestamp asc
| extend Same = DeviceName == prev(DeviceName) and RemoteUrl == prev(RemoteUrl) and InitiatingProcessFileName == prev(InitiatingProcessFileName)
| extend Gap = iff(Same, (Timestamp - prev(Timestamp)) / 1s, real(null))
| summarize Connections = count(), Deviation = stdev(Gap) by DeviceName, RemoteUrl, InitiatingProcessFileName
| where Connections >= 20 and Deviation < 10
| summarize Devices = count(), LargestDeviation = round(max(Deviation), 1) by RemoteUrl, InitiatingProcessFileName
```

| RemoteUrl | InitiatingProcessFileName | Devices | LargestDeviation |
| --- | --- | ---: | ---: |
| metrics.adatum0.example | healthagent.exe | 200 | 1.5 |

Two hundred beacons! All of them are Contoso's monitoring agent, one on each server.

The real implant isn't on the list. Its gaps have a deviation of 48 seconds, because it waits five minutes **plus or minus a random bit**, here up to two minutes. That random bit is called jitter, and it's a common setting in attack tools. It exists to beat the query you just ran.

So "perfectly regular" finds software written by honest people. You need a rule that accepts some wobble, and a second question to sort the honest ones out.

## When to use it

| Reach for | When | Security example |
| --- | --- | --- |
| `prev()` | You need the time since the previous event | Gaps between connections, sign-ins or commands |
| `percentiles()` on the gaps | You want to know how regular something is, even with jitter or breaks | Beacons with a sleep time and random jitter |
| `series_periods_detect()` | You don't know the rhythm and want the data to tell you | "Does this traffic repeat, and how often?" |
| `series_periods_validate()` | You already know the period to check for, and want a score for it | "The report says it sleeps for 5 minutes. Which devices match?" |

### When not to use it

- **You have the domain or address already.** Search for it. No statistics needed.
- **The implant is chatty or lazy.** With a connection that stays open there are no gaps to measure. With two calls a day, there aren't enough.
- **Rarity alone answers the question.** If almost nothing in your company is contacted by only one device, start there. Step 3 is honest about how far that gets you in this lab.
- **Your logs don't keep every connection.** See the production section before you trust a gap.

## How it works

Sort the connections by time, and subtract each time from the next one. That gives you a list of gaps. Then ask two things:

1. **What's a typical gap?** Use the median, the middle value when you sort them.
2. **How much do the gaps vary?** Take the middle half of the gaps, from the 25th to the 75th percentile, and measure how wide it is. That's the **interquartile range**. Divide it by the median and you get a jitter score that means the same for a five-minute beacon and a six-hour one.

People don't work like this. They click six links in a minute, then go to lunch.

{{< chart >}}
type: 'bar',
data: {"labels": ["0 s", "30 s", "60 s", "90 s", "120 s", "150 s", "180 s", "210 s", "240 s", "270 s", "300 s", "330 s", "360 s", "390 s", "420 s", "450 s", "480 s", "510 s", "540 s", "570 s", "600 s", "630 s", "660 s", "690 s", "720 s", "750 s", "780 s", "810 s", "840 s", "870 s", "900+ s"], "datasets": [{"label": "wks-0417 to telemetry-sync.example", "data": [0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 3.8, 9.4, 13.6, 20.9, 19.9, 21.6, 9.4, 1.4, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0], "backgroundColor": "#257de0", "borderWidth": 0, "grouped": false, "barPercentage": 0.9, "categoryPercentage": 1, "order": 2}, {"type": "line", "label": "wks-0011 to www0.fabrikam0.example", "data": [7.0, 4.0, 3.0, 6.0, 5.0, 5.0, 0.0, 3.0, 3.0, 5.0, 4.0, 1.0, 4.0, 0.0, 2.0, 8.0, 1.0, 1.0, 2.0, 2.0, 4.0, 0.0, 1.0, 3.0, 0.0, 1.0, 2.0, 1.0, 0.0, 1.0, 21.0], "borderColor": "#f47230", "backgroundColor": "#f47230", "borderWidth": 2, "pointRadius": 0, "order": 1}]},
options: {
  animation: false,
  interaction: { mode: 'index', intersect: false },
  plugins: { title: { display: true, color: document.documentElement.classList.contains('dark') ? '#d4d4d4' : '#525252', text: "Seconds between connections on 19 November, share of all gaps (%)" }, legend: { labels: { color: document.documentElement.classList.contains('dark') ? '#d4d4d4' : '#525252' } }, tooltip: { filter: (item) => item.raw !== null } },
  scales: {
    x: { grid: { display: false }, ticks: { color: document.documentElement.classList.contains('dark') ? '#d4d4d4' : '#525252', autoSkip: false, maxRotation: 0, callback: (value) => ({"0": "0 s", "5": "150 s", "10": "300 s", "15": "450 s", "20": "600 s", "25": "750 s", "30": "900+ s"})[value] ?? null } },
    y: { grid: { color: document.documentElement.classList.contains('dark') ? '#404040' : '#e5e5e5' }, ticks: { color: document.documentElement.classList.contains('dark') ? '#d4d4d4' : '#525252' }, beginAtZero: true, max: 25 }
  }
}
{{< /chart >}}

<p class="text-sm text-neutral">Share of gaps between connections by length on 19 November. For wks-0417 to telemetry-sync.example, every gap is between 180 and 420 seconds, with most near 300. For wks-0011 to www0.fabrikam0.example, gaps are spread from 0 to over 900 seconds, and 21 percent are 900 or longer.</p>

The bars are the implant. The orange line is an ordinary laptop talking to a popular site. It has no favorite gap at all.

## Build it step by step

### Step 1: Measure the gaps for one domain

```SQL
DeviceNetworkEvents
| where RemoteUrl == "telemetry-sync.example"
| order by Timestamp asc
| extend Gap = (Timestamp - prev(Timestamp)) / 1s
| summarize Connections = count(), Average = avg(Gap), Deviation = stdev(Gap), (P25, Median, P75) = percentiles(Gap, 25, 50, 75)
| extend Jitter = round((P75 - P25) / Median, 2)
```

| Connections | Average | Deviation | P25 | Median | P75 | Jitter |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 3,501 | 300 | 49 | 264 | 300 | 336 | 0.24 |

Half of all gaps are between 264 and 336 seconds. That's a width of about 71 seconds on a median of 300, so the jitter score is 0.24.

`prev()` reads the row above, whatever it is, so the rows have to be sorted first. With more than one device in the results, it happily subtracts one laptop's time from another's. That's why the first query compared the device, domain and process before it trusted the gap.

### Step 2: See why the deviation lets you down

Laptops sleep. Suppose this one was only on from 15:00 to midnight UTC, which is Rosa's working day in Denver:

```SQL
DeviceNetworkEvents
| where RemoteUrl == "telemetry-sync.example" and hourofday(Timestamp) between (15 .. 23)
| order by Timestamp asc
| extend Gap = (Timestamp - prev(Timestamp)) / 1s
| summarize Connections = count(), Average = avg(Gap), Deviation = stdev(Gap), (P25, Median, P75) = percentiles(Gap, 25, 50, 75)
| extend Jitter = round((P75 - P25) / Median, 2)
```

| Connections | Average | Deviation | P25 | Median | P75 | Jitter |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1,341 | 784 | 5,089 | 268 | 300 | 335 | 0.23 |

A dozen long nights push the deviation from 49 seconds to more than 5,000 and ruin the average. The median and the jitter score hardly notice, because a dozen strange gaps out of 1,340 can't move the middle half.

### Step 3: Score everyone, then ask who else goes there

Now accept jitter up to 0.35 instead of demanding perfection:

```SQL
let Regular = materialize(
    DeviceNetworkEvents
    | where Timestamp between (datetime(2026-11-19) .. datetime(2026-11-20)) and RemoteIPType == "Public"
    | order by DeviceName asc, RemoteUrl asc, InitiatingProcessFileName asc, Timestamp asc
    | extend Same = DeviceName == prev(DeviceName) and RemoteUrl == prev(RemoteUrl) and InitiatingProcessFileName == prev(InitiatingProcessFileName)
    | extend Gap = iff(Same, (Timestamp - prev(Timestamp)) / 1s, real(null))
    | summarize Connections = count(), (P25, Median, P75) = percentiles(Gap, 25, 50, 75) by DeviceName, RemoteUrl, InitiatingProcessFileName
    | where Connections >= 20
    | extend Jitter = (P75 - P25) / Median
    | where Jitter < 0.35);
let Prevalence = DeviceNetworkEvents
    | where RemoteUrl in ((Regular | distinct RemoteUrl))
    | summarize Devices = dcount(DeviceName), FirstSeen = min(Timestamp) by RemoteUrl;
Regular
| join kind=inner Prevalence on RemoteUrl
| summarize Pairs = count(), Median = round(avg(Median), 0), Jitter = round(max(Jitter), 3), take_any(Devices, FirstSeen) by RemoteUrl, InitiatingProcessFileName
| order by Pairs desc
```

| RemoteUrl | InitiatingProcessFileName | Pairs | Median | Jitter | Devices | FirstSeen |
| --- | --- | ---: | ---: | ---: | ---: | --- |
| metrics.adatum0.example | healthagent.exe | 200 | 900 | 0.003 | 200 | 1 Nov 00:00 |
| telemetry-sync.example | rundll32.exe | 1 | 301 | 0.234 | 1 | 18 Nov 15:42 |

The query goes over the table twice. The first pass measures gaps for one day, which is the heavy part. The second counts devices over the whole month, but only for the few names that survived. `materialize()` keeps the first result, because it's used twice ([module 1](/courses/advanced-kql/01-toscalar-and-materialize/)).

Two names left, and the last two columns settle it. Two hundred devices have used the first one since the month began. One laptop uses the second, and nobody had contacted it before 18 November.

Add `| where Devices <= 3` and the only thing left is the implant. This is what each question does on its own for that day:

| Rule | Result |
| --- | --- |
| At least 20 connections from one process to one domain | 215 pairs |
| Deviation under 10 seconds | 200 pairs, all harmless |
| Jitter score under 0.35 | 201 pairs, one of them the implant |
| Domain contacted by 3 devices or fewer that day, on its own | 160 domains |
| Jitter score under 0.35 **and** 3 devices or fewer all month | 1 pair, the implant |

{{< alert "lightbulb" >}}
The lab makes this look easier than it is. Over the whole month, telemetry-sync.example is the **only** public domain here that fewer than 100 devices contacted, so a prevalence count over 30 days finds it with no beacon math at all. Real companies have a long tail of domains that only one person ever visits, and that's where the jitter score earns its place.
{{< /alert >}}

### Step 4: Ask who is calling

```SQL
DeviceNetworkEvents
| where RemoteUrl == "telemetry-sync.example"
| summarize Connections = count(), First = min(Timestamp), Last = max(Timestamp) by DeviceName, RemoteIP, RemotePort, InitiatingProcessCommandLine
```

| DeviceName | RemoteIP | RemotePort | InitiatingProcessCommandLine | Connections | First | Last |
| --- | --- | ---: | --- | ---: | --- | --- |
| wks-0417.contoso.com | 198.19.77.41 | 443 | rundll32.exe C:\Users\Public\msupd.dat,Start | 3,501 | 18 Nov 15:42 | 30 Nov 19:21 |

`rundll32.exe` is a normal part of Windows, but it has no business loading a `.dat` file from the Public folder and running it for 12 days. [Module 4](/courses/advanced-kql/04-rare-and-first-seen/) shows where it came from: Excel started it, two minutes before the first call.

### Step 5: Let the data find the rhythm

You may prefer to ask Kusto for the period instead of measuring gaps. Give `series_periods_detect()` a regular series, the shortest and longest period to look for (counted in bins), and how many periods you want back:

```SQL
DeviceNetworkEvents
| where RemoteUrl == "telemetry-sync.example"
| make-series Calls = count() default = 0 on Timestamp from datetime(2026-11-19) to datetime(2026-11-26) step 1m
| extend (Period, Strength) = series_periods_detect(Calls, 4.0, 60.0, 1)
| extend (Checked, CheckedStrength) = series_periods_validate(Calls, 5.0, 15.0)
| project Period, Strength, Checked, CheckedStrength
```

| Period | Strength | Checked | CheckedStrength |
| --- | --- | --- | --- |
| [5] | [0.49] | [5, 15] | [0.49, 0] |

It found five bins of one minute. The strength runs from 0 to 1, and 0.49 is the jitter showing. For comparison, `healthagent.exe` on srv-app07 gets a period of 15 with a strength of 1.0.

`series_periods_validate()` only scores the periods you name: 5 gets the same 0.49, and 15 gets a zero. It helps when you already have a number, such as a five-minute sleep time from a malware report, and want to score many devices against that one number.

**For hunting beacons across a company, measure gaps. Keep the period functions for a single conversation that you want to understand.** They're picky about bin size, and jitter wears them down faster.

<details>
<summary>Show how bin size and jitter break it</summary>

**The size of the bin.** A period must cover at least 4 bins, and at most half of the series. On the same traffic, 30-second bins find the five minutes with a strength of only 0.25. Two-minute bins give the wrong answer, 8 minutes. Bins of 5 minutes or 1 hour find nothing, because five minutes is now shorter than 4 bins.

**The amount of jitter.** The lab has only one implant, so this query invents some. Each one calls 288 times with a pause of 300 seconds, plus or minus up to the number of seconds in `Wobble`:

```SQL
range Wobble from 0 to 180 step 30
| extend Call = range(1, 288, 1)
| mv-expand Call to typeof(long)
| extend Pause = 300.0 - Wobble + 2.0 * Wobble * hash(Call, 1000) / 1000
| order by Wobble asc, Call asc
| extend Timestamp = datetime(2026-11-19) + row_cumsum(Pause, Wobble != prev(Wobble)) * 1s
| make-series Calls = count() default = 0 on Timestamp from datetime(2026-11-19) to datetime(2026-11-20) step 1m by Wobble
| extend (Period, Strength) = series_periods_detect(Calls, 4.0, 60.0, 1)
| project Wobble, Period = toint(Period[0]), Strength = round(todouble(Strength[0]), 2)
| order by Wobble asc
```

`hash(Call, 1000)` turns each call number into a number from 0 to 999 that looks random but is the same every time you run the query. `row_cumsum()` is a running total, so it adds up the pauses to get the time of each call. Its second argument starts the total again when the next implant begins.

| Wobble | Period | Strength |
| ---: | ---: | ---: |
| 0 | 5 | 1.0 |
| 30 | 5 | 0.8 |
| 60 | 5 | 0.55 |
| 90 | 5 | 0.34 |
| 120 | 5 | 0.26 |
| 150 | 0 | 0 |
| 180 | 0 | 0 |

At 150 seconds, which is half of the pause, the rhythm is gone. The gap method fades more gracefully. Its score for the same made-up implants is 0.20 at 60 seconds, 0.30 at 90 and 0.49 at 150, so you can raise the limit and pay for it with noise.

</details>

## Tune it

- **Jitter limit.** 0.35 is a starting point. For comparison, 14 laptops had at least 20 Edge connections to one domain that day, and the most regular of those scored 0.71. If you raise the limit to 0.5, keep the prevalence filter tight.
- **Minimum connections.** With only a handful of gaps, a low jitter score can be luck. Twenty in a day is a reasonable floor. The exercise looks at what it costs you.
- **Group by process.** Without the process name, a browser and an implant that use the same domain blend together and the pattern is lost.
- **Popular domains.** If an attacker calls home through a big cloud service, the prevalence filter throws it out, so don't make this your only rule.
- **Memory.** One day finishes in about a second. Grouping the full month by device and domain used up 11 GB of memory and took our database down with it. Filter by day first.

## Take it to production

```SQL
let Regular = materialize(
    DeviceNetworkEvents
    | where Timestamp > ago(1d)
    | where RemoteIPType == "Public" and ActionType == "ConnectionSuccess"
    | extend Destination = iff(isnotempty(RemoteUrl), RemoteUrl, RemoteIP)
    | project Timestamp, ReportId, DeviceId, DeviceName, Destination, InitiatingProcessFileName, InitiatingProcessCommandLine
    | order by DeviceId asc, Destination asc, InitiatingProcessFileName asc, Timestamp asc
    | extend Same = DeviceId == prev(DeviceId) and Destination == prev(Destination) and InitiatingProcessFileName == prev(InitiatingProcessFileName)
    | extend Gap = iff(Same, (Timestamp - prev(Timestamp)) / 1s, real(null))
    | summarize arg_max(Timestamp, ReportId, DeviceName, InitiatingProcessCommandLine), Connections = count(), (P25, Median, P75) = percentiles(Gap, 25, 50, 75) by DeviceId, Destination, InitiatingProcessFileName
    | where Connections >= 20 and Median >= 10
    | extend Jitter = round((P75 - P25) / Median, 2)
    | where Jitter < 0.35);
let Names = Regular | distinct Destination;
let Prevalence = DeviceNetworkEvents
    | where Timestamp > ago(30d)
    | where RemoteUrl in (Names) or RemoteIP in (Names)
    | extend Destination = iff(isnotempty(RemoteUrl), RemoteUrl, RemoteIP)
    | summarize Devices = dcount(DeviceId), FirstSeen = min(Timestamp) by Destination
    | where Devices <= 3;
Regular
| join kind=inner Prevalence on Destination
| project Timestamp, ReportId, DeviceId, DeviceName, Destination, Devices, FirstSeen, InitiatingProcessFileName, InitiatingProcessCommandLine, Connections, MedianSeconds = round(Median, 0), Jitter
```

What changed from the lab version:

- `ago()` replaces the fixed dates. Gaps are measured over the last day, and the devices are counted over 30 days.
- `Destination` falls back to the address when a connection has no `RemoteUrl`.
- It only counts successful connections, and it skips pairs with a median gap under 10 seconds, because a page that loads 20 things at once isn't a beacon.
- `Devices <= 3` is part of the rule.
- `arg_max()` keeps `Timestamp`, `ReportId` and the command line from the latest connection.

Before you turn it on:

- **Schedule it every 24 hours** ([why](/courses/advanced-kql/01-toscalar-and-materialize/#take-it-to-production)). The same section explains why a little overlap helps when events arrive late. If you want it faster, an hourly rule with a four-hour lookback can still see 48 calls from a five-minute beacon, but it can't tell you whether the domain is new.
- **Defender doesn't promise every connection.** Microsoft says that Defender for Endpoint limits what it collects to cut noise, and that its optional aggregated reporting sums up repeated events over one hour. Those arrive as `ConnectionSuccessAggregatedReport`, one row for many connections, so the query leaves them out. Before you rely on this, run a test beacon on a lab device and count how many of its connections arrive.
- **Firewall and proxy logs are often better for this.** If you have them in Microsoft Sentinel, the same math works on them.
- **Large companies** can drop their ten busiest, best-known domains before the `order by`, because sorting a day of traffic is the expensive part.
- **It ignores failed connections.** An implant whose server is down keeps trying. Look up those action types in the schema reference in the Defender portal, and run a second copy for them.

## Your turn

Every device at Contoso also runs `updatesvc.exe`. The rule in step 3 didn't list it.

1. Measure the gaps of `updatesvc.exe` for each device over the whole month. What's the rhythm, and how regular is it?
2. Why did the rule miss it? Is that good or bad?
3. An attacker names their implant `updatesvc.exe`, calls every six hours and uses their own domain. Which one-line question finds it?

<details>
<summary>Show the answer</summary>

```SQL
DeviceNetworkEvents
| where InitiatingProcessFileName == "updatesvc.exe"
| order by DeviceName asc, RemoteUrl asc, Timestamp asc
| extend Same = DeviceName == prev(DeviceName) and RemoteUrl == prev(RemoteUrl)
| extend GapHours = iff(Same, (Timestamp - prev(Timestamp)) / 1h, real(null))
| summarize Connections = count(), (P25, Median, P75) = percentiles(GapHours, 25, 50, 75) by DeviceName, RemoteUrl
| extend Jitter = (P75 - P25) / Median
| summarize Devices = count(), Connections = sum(Connections), MedianHours = round(avg(Median), 2), LargestJitter = round(max(Jitter), 4) by RemoteUrl
```

| RemoteUrl | Devices | Connections | MedianHours | LargestJitter |
| --- | ---: | ---: | ---: | ---: |
| updates.litware0.example | 1,200 | 144,000 | 6.0 | 0.0002 |

1. It calls every six hours, and it's more regular than any person or most implants.
2. Four calls a day is below the minimum of 20, which only catches a pause of up to about an hour. Here that's good, because it's an updater on all 1,200 devices. It's also a warning: an implant that calls every six hours slips through in the same way. To find slow beacons, run the gap query over 30 days with a minimum of about 50 connections, on domains that few devices use.
3. "Which domains does this process name talk to, and how many devices use each?" The real updater has one domain and 1,200 devices. A fake one would be a second row with a count of 1, however well it keeps time. Counting devices per **process and domain** also helps when an implant hides behind a popular cloud service, because `rundll32.exe` talking to a popular site is still rare.

</details>

## Read more

- [prev()](https://learn.microsoft.com/kusto/query/prev-function), [percentiles()](https://learn.microsoft.com/kusto/query/percentiles-aggregation-function), [series_periods_detect()](https://learn.microsoft.com/kusto/query/series-periods-detect-function) and [series_periods_validate()](https://learn.microsoft.com/kusto/query/series-periods-validate-function) on Microsoft Learn
- [Aggregated reporting in Defender for Endpoint](https://learn.microsoft.com/defender-endpoint/aggregated-reporting) and the [DeviceNetworkEvents](https://learn.microsoft.com/defender-xdr/advanced-hunting-devicenetworkevents-table) table

---

This page and its files are on [GitHub](https://github.com/AttacktheSOC/advanced-kql-for-security/tree/main/lessons/08-beaconing).
