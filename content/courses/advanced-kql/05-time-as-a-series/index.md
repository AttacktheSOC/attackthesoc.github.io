+++
title = "Module 5: Finding what isn't there with make-series and series_fir()"
description = "Turn events into a series so you can see the hours when nothing happened."
weight = 50
tags = ["KQL", "Advanced KQL"]
authors = ["Dylan Tenebruso"]
showTableOfContents = true
showDate = false
invertPagination = true
summary = "Turn events into a series so you can see the hours when nothing happened."
draft = false
+++

- **You'll find:** a server that stopped logging processes for 14 hours while people were still signing in to it.
- **Functions:** `make-series`, `series_stats()`, `series_stats_dynamic()`, `series_fir()`, `series_fill_linear()`, `series_fill_forward()`
- **Table:** `DeviceProcessEvents`, with `DeviceNetworkEvents` and `DeviceLogonEvents` to check the story
- **Before you start:** [set up your lab](/courses/advanced-kql/setup/)

## The situation

An attacker who turns off your sensor doesn't trigger your detections. That's the point of turning it off. Would you notice if a server went quiet?

You count events per hour and look for zeros:

```SQL
DeviceProcessEvents
| where DeviceName startswith "srv-"
| summarize Events = count() by DeviceName, Hour = bin(Timestamp, 1h)
| where Events == 0
```

No rows. Great news, except that this query **can't** return a row. `summarize` makes one row for each hour that has events. An hour without any isn't a zero. It's just missing.

The better intermediate answer is to ask when each server was last seen. The lab's data doesn't move, so `RunAt` plays the part of `now()`:

```SQL
let RunAt = datetime(2026-11-24 18:00);
DeviceProcessEvents
| where DeviceName startswith "srv-" and Timestamp < RunAt
| summarize LastSeen = max(Timestamp) by DeviceName
| extend SilentHours = round((RunAt - LastSeen) / 1h, 1)
| where SilentHours >= 2
```

| DeviceName | LastSeen | SilentHours |
| --- | --- | ---: |
| srv-app12.contoso.com | 24 Nov 13:58 | 4.0 |

That works, and it's cheap. Now change `RunAt` to `datetime(2026-11-25 06:00)`, which is when a morning report might run. You get **no rows**. The server came back at 04:04, so its last event is recent and the 14-hour hole behind it is invisible.

This check only finds a silence that's still going on. To find one that has ended, you need a row for every hour, including the hours when nothing happened.

## When to use it

| Reach for | When | Security example |
| --- | --- | --- |
| `make-series` | The empty time slots matter, or you want to use any `series_` function | A sensor that went quiet, a backup job that didn't run |
| `series_stats()` | You want the lowest, highest and average point of each series, each in its own column | "Which servers ever had an empty hour, and when was the first?" |
| `series_stats_dynamic()` | You only need one of those numbers | "What's usual for this server?" |
| `series_fir()` | Single points are jumpy and you care about a stretch of time | Four quiet hours in a row, not one unlucky hour |
| `series_fill_linear()`, `series_fill_forward()` | A gap would spoil the next calculation, and you have a reason to guess what belonged there | Estimating how many events you lost |

### When not to use it

- **You only need to know who is silent right now.** Use `max(Timestamp)`, as above. It's simpler, it's cheaper and it can run every hour.
- **Empty slots don't matter.** `summarize ... by bin()` is fine, and its rows are easier to filter and join.
- **Silence is normal for that kind of device.** Laptops get closed. Step 5 shows what happens if you forget.
- **The device never reported at all.** `make-series` can only make a series for a name that shows up in the data at least once. Compare against your inventory for those.

## How it works

`make-series` puts all the values for one device in a **single row**, as a list with one slot for each hour. If a slot has no events, it gets the value after `default =`.

`from` and `to` matter here. Without them, each series starts at its own first event and ends at its own last one, so a server that died on Tuesday looks healthy right up to the end of its list. `to` isn't included: `to datetime(2026-12-01)` ends with the last hour of 30 November.

Once you have a list, `series_fir()` slides a small window along it. FIR stands for finite impulse response, which is an engineering name for a weighted moving average. With `dynamic([1, 1, 1, 1])` every point becomes the average of itself and the three points before it.

{{< chart >}}
type: 'bar',
data: {"labels": ["Mon 23 Nov 00:00", "Mon 23 Nov 01:00", "Mon 23 Nov 02:00", "Mon 23 Nov 03:00", "Mon 23 Nov 04:00", "Mon 23 Nov 05:00", "Mon 23 Nov 06:00", "Mon 23 Nov 07:00", "Mon 23 Nov 08:00", "Mon 23 Nov 09:00", "Mon 23 Nov 10:00", "Mon 23 Nov 11:00", "Mon 23 Nov 12:00", "Mon 23 Nov 13:00", "Mon 23 Nov 14:00", "Mon 23 Nov 15:00", "Mon 23 Nov 16:00", "Mon 23 Nov 17:00", "Mon 23 Nov 18:00", "Mon 23 Nov 19:00", "Mon 23 Nov 20:00", "Mon 23 Nov 21:00", "Mon 23 Nov 22:00", "Mon 23 Nov 23:00", "Tue 24 Nov 00:00", "Tue 24 Nov 01:00", "Tue 24 Nov 02:00", "Tue 24 Nov 03:00", "Tue 24 Nov 04:00", "Tue 24 Nov 05:00", "Tue 24 Nov 06:00", "Tue 24 Nov 07:00", "Tue 24 Nov 08:00", "Tue 24 Nov 09:00", "Tue 24 Nov 10:00", "Tue 24 Nov 11:00", "Tue 24 Nov 12:00", "Tue 24 Nov 13:00", "Tue 24 Nov 14:00", "Tue 24 Nov 15:00", "Tue 24 Nov 16:00", "Tue 24 Nov 17:00", "Tue 24 Nov 18:00", "Tue 24 Nov 19:00", "Tue 24 Nov 20:00", "Tue 24 Nov 21:00", "Tue 24 Nov 22:00", "Tue 24 Nov 23:00", "Wed 25 Nov 00:00", "Wed 25 Nov 01:00", "Wed 25 Nov 02:00", "Wed 25 Nov 03:00", "Wed 25 Nov 04:00", "Wed 25 Nov 05:00", "Wed 25 Nov 06:00", "Wed 25 Nov 07:00", "Wed 25 Nov 08:00", "Wed 25 Nov 09:00", "Wed 25 Nov 10:00", "Wed 25 Nov 11:00", "Wed 25 Nov 12:00", "Wed 25 Nov 13:00", "Wed 25 Nov 14:00", "Wed 25 Nov 15:00", "Wed 25 Nov 16:00", "Wed 25 Nov 17:00", "Wed 25 Nov 18:00", "Wed 25 Nov 19:00", "Wed 25 Nov 20:00", "Wed 25 Nov 21:00", "Wed 25 Nov 22:00", "Wed 25 Nov 23:00"], "datasets": [{"label": "Events", "data": [6, 10, 15, 7, 9, 9, 6, 9, 8, 8, 7, 4, 14, 11, 7, 9, 9, 7, 8, 8, 9, 10, 3, 7, 10, 6, 12, 10, 9, 14, 11, 8, 6, 6, 8, 5, 9, 11, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7, 10, 7, 8, 9, 6, 11, 9, 10, 10, 16, 5, 15, 10, 14, 12, 10, 4, 13, 9], "backgroundColor": "#257de0", "borderWidth": 0, "grouped": false, "barPercentage": 0.9, "categoryPercentage": 1, "order": 2}, {"type": "line", "label": "Four-hour average", "data": [8.25, 8.25, 10.5, 9.5, 10.25, 10.0, 7.75, 8.25, 8.0, 7.75, 8.0, 6.75, 8.25, 9.0, 9.0, 10.25, 9.0, 8.0, 8.25, 8.0, 8.0, 8.75, 7.5, 7.25, 7.5, 6.5, 8.75, 9.5, 9.25, 11.25, 11.0, 10.5, 9.75, 7.75, 7.0, 6.25, 7.0, 8.25, 6.25, 5.0, 2.75, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 1.75, 4.25, 6.0, 8.0, 8.5, 7.5, 8.5, 8.75, 9.0, 10.0, 11.25, 10.25, 11.5, 11.5, 11.0, 12.75, 11.5, 10.0, 9.75, 9.0], "borderColor": "#f47230", "backgroundColor": "#f47230", "borderWidth": 2, "pointRadius": 0, "order": 1}]},
options: {
  animation: false,
  interaction: { mode: 'index', intersect: false },
  plugins: { title: { display: true, color: document.documentElement.classList.contains('dark') ? '#d4d4d4' : '#525252', text: "Process events on srv-app12, per hour (UTC)" }, legend: { labels: { color: document.documentElement.classList.contains('dark') ? '#d4d4d4' : '#525252' } }, tooltip: { filter: (item) => item.raw !== null } },
  scales: {
    x: { grid: { display: false }, ticks: { color: document.documentElement.classList.contains('dark') ? '#d4d4d4' : '#525252', autoSkip: false, maxRotation: 0, callback: (value) => ({"12": "Mon 23 Nov", "36": "Tue 24 Nov", "60": "Wed 25 Nov"})[value] ?? null } },
    y: { grid: { color: document.documentElement.classList.contains('dark') ? '#404040' : '#e5e5e5' }, ticks: { color: document.documentElement.classList.contains('dark') ? '#d4d4d4' : '#525252' }, beginAtZero: true, max: 20 }
  }
}
{{< /chart >}}

<p class="text-sm text-neutral">Process events per hour on srv-app12 from 23 to 25 November, with a four-hour average. The server logs between 3 and 16 events an hour, then 14 hours of zero from 14:00 on 24 November. The average reaches zero at 17:00.</p>

One hour has only 3 events, and that means nothing. The average shrugs it off, but falls all the way to zero for the real gap. It also reacts late, which is the price of being calm.

## Build it step by step

### Step 1: Give every hour a slot

```SQL
DeviceProcessEvents
| where DeviceName startswith "srv-"
| make-series Events = count() default = 0 on Timestamp from datetime(2026-11-01) to datetime(2026-12-01) step 1h by DeviceName
| extend (Lowest, LowestAt, Highest, HighestAt, Average) = series_stats(Events)
| where Lowest == 0
| project DeviceName, FirstEmptyHour = todatetime(Timestamp[toint(LowestAt)]), Highest, Average = round(Average, 1)
| order by FirstEmptyHour asc
```

This time the zeros are there. Ten of the 200 servers had at least one empty hour. These are four of them:

| DeviceName | FirstEmptyHour | Highest | Average |
| --- | --- | ---: | ---: |
| srv-app56.contoso.com | 5 Nov 00:00 | 20 | 9.6 |
| srv-sql23.contoso.com | 7 Nov 08:00 | 19 | 9.5 |
| ... | | | |
| srv-app12.contoso.com | 24 Nov 14:00 | 22 | 9.2 |
| ... | | | |
| srv-web10.contoso.com | 30 Nov 02:00 | 20 | 9.5 |

`series_stats()` returns the **position** of the lowest point, counted from 0. `Timestamp[...]` turns that position back into a time.

So we have ten suspects and one real problem. A server that averages nine events an hour will have an empty one now and then, by pure luck, and 200 servers times 720 hours gives luck a lot of tries. `series_stats()` tells you where the first zero is, but not how long it lasted.

### Step 2: Ask for a quiet stretch

Use the four-hour average, and compare it to what's usual **for that server**:

```SQL
DeviceProcessEvents
| where DeviceName startswith "srv-"
| make-series Events = count() default = 0 on Timestamp from datetime(2026-11-01) to datetime(2026-12-01) step 1h by DeviceName
| extend Usual = todouble(series_stats_dynamic(Events).avg), Rolling = series_fir(Events, dynamic([1, 1, 1, 1]))
| mv-expand Timestamp to typeof(datetime), Rolling to typeof(real)
| where Timestamp >= datetime(2026-11-01 03:00) and Rolling < 0.25 * Usual
| summarize QuietHours = count(), FirstQuiet = min(Timestamp), LastQuiet = max(Timestamp), Usual = round(take_any(Usual), 1) by DeviceName
```

| DeviceName | QuietHours | FirstQuiet | LastQuiet | Usual |
| --- | ---: | --- | --- | ---: |
| srv-app12.contoso.com | 12 | 24 Nov 17:00 | 25 Nov 04:00 | 9.2 |

One server, and it's the right one. You didn't write an exclusion for the nine unlucky ones.

Two parts of that query are new:

- **`series_stats_dynamic()`** gives the same numbers as `series_stats()`, packed into one value, and `.avg` picks out the average. `todouble()` then makes it a proper number, because values from a packed list have no fixed type.
- **`mv-expand`** turns the lists back into rows, one for each hour. Name both lists in the same `mv-expand` and they're opened side by side, so each time stays with its own average. `to typeof(...)` says what type the values are, because otherwise they have no fixed type either.

And two details to know about:

- **The times are late.** Each average looks back over four hours, so the flag starts up to three hours after the silence does. The real gap is 14:00 to 04:00.
- **The first three hours are unreliable.** There's nothing before the start of the list, and `series_fir()` still divides by four. Give it a steady 8 events an hour and you get 2, 4, 6, 8, 8. That's why the query skips everything before 03:00 on 1 November.

### Step 3: See why "zero" is too strict

Was the server really off? Look at its network events around the gap:

```SQL
DeviceNetworkEvents
| where DeviceName == "srv-app12.contoso.com"
| make-series Events = count() default = 0 on Timestamp from datetime(2026-11-24) to datetime(2026-11-26) step 1h
| extend Rolling = series_fir(Events, dynamic([1, 1, 1, 1]))
| mv-expand Timestamp to typeof(datetime), Events to typeof(long), Rolling to typeof(real)
| where Timestamp between (datetime(2026-11-24 13:00) .. datetime(2026-11-25 04:00))
```

| Timestamp | Events | Rolling |
| --- | ---: | ---: |
| 24 Nov 13:00 | 9 | 18 |
| 24 Nov 14:00 | 0 | 10.5 |
| 24 Nov 15:00 | 0 | 6.5 |
| 24 Nov 16:00 | 1 | 2.5 |
| 24 Nov 17:00 | 0 | 0.25 |
| ... | | |
| 24 Nov 22:00 | 1 | 0.25 |
| ... | | |
| 25 Nov 03:00 | 0 | 0 |
| 25 Nov 04:00 | 15 | 3.75 |

There are two lonely events in the middle. A rule that looks for zeros in a row sees three separate gaps of 2, 5 and 5 hours. The rolling average sees one long one, because a single event in four hours is still far below this server's usual 16 an hour.

That's why step 2 says "less than a quarter of usual" and not "zero". A broken sensor rarely has the courtesy to stop completely.

### Step 4: Find out what the server was doing

```SQL
union
    (DeviceNetworkEvents | project Timestamp, DeviceName, Source = "Network", Detail = strcat(InitiatingProcessFileName, " to ", RemoteUrl)),
    (DeviceLogonEvents | project Timestamp, DeviceName, Source = "Logon", Detail = strcat(AccountName, " from ", RemoteDeviceName, ", ", LogonType))
| where DeviceName == "srv-app12.contoso.com"
| where Timestamp between (datetime(2026-11-24 14:00) .. datetime(2026-11-25 04:00))
| project Timestamp, Source, Detail
| order by Timestamp asc
```

| Timestamp | Source | Detail |
| --- | --- | --- |
| 24 Nov 16:39 | Network | updatesvc.exe to updates.litware0.example |
| 24 Nov 19:20 | Logon | ben.vargas from wks-0721.contoso.com, RemoteInteractive |
| 24 Nov 22:39 | Network | updatesvc.exe to updates.litware0.example |
| 25 Nov 00:35 | Logon | elena.gupta from wks-0804.contoso.com, RemoteInteractive |

The server wasn't off. Two people signed in over Remote Desktop while the process log was empty, and a Remote Desktop session starts processes. **A quiet machine and a blind sensor are different problems, and only a second table tells them apart.**

So run a silence check on each table separately. In the logon table, this server looked alive at 19:20.

The lab can't tell you why it happened. In real life you'd look for a planned change around 13:58 and check the sensor itself.

### Step 5: Watch it fall apart on laptops

Remove the line that says `where DeviceName startswith "srv-"` from step 2 and count what comes back for each kind of device:

```SQL
DeviceProcessEvents
| make-series Events = count() default = 0 on Timestamp from datetime(2026-11-01) to datetime(2026-12-01) step 1h by DeviceName
| extend Usual = todouble(series_stats_dynamic(Events).avg), Rolling = series_fir(Events, dynamic([1, 1, 1, 1]))
| mv-expand Timestamp to typeof(datetime), Rolling to typeof(real)
| where Timestamp >= datetime(2026-11-01 03:00) and Rolling < 0.25 * Usual
| summarize QuietHours = count(), Devices = dcount(DeviceName) by Kind = substring(DeviceName, 0, 3)
```

| Kind | QuietHours | Devices |
| --- | ---: | ---: |
| wks | 36,340 | 998 |
| srv | 12 | 1 |

Nearly every laptop gets flagged, because laptops are busy by day and quiet at night. Their average sits between the two and describes neither. (Real ones are closed in a bag at night, so yours will look worse.)

A server that runs around the clock can be compared to its own average. A laptop needs a rhythm, which is [module 6](/courses/advanced-kql/06-seasonality-and-anomalies/), or a slower question such as "did it report at all on any workday this week?"

### Step 6: Estimate what you lost

Your incident lead will ask how blind you were. Leave the empty hours as `null`, which means "no value", and let a function guess what belonged there. For srv-app12 the answer is somewhere between 120 and 150 process events.

<details>
<summary>Show how to fill the gaps, and why to be careful</summary>

```SQL
DeviceProcessEvents
| where DeviceName == "srv-app12.contoso.com"
| make-series Events = count() default = long(null) on Timestamp from datetime(2026-11-01) to datetime(2026-12-01) step 1h
| extend Line = series_fill_linear(Events), Forward = series_fill_forward(Events)
| project Logged = array_sum(Events), LostByLine = array_sum(Line) - array_sum(Events), LostByForward = array_sum(Forward) - array_sum(Events)
```

| Logged | LostByLine | LostByForward |
| ---: | ---: | ---: |
| 6,590 | 119 | 154 |

`series_fill_linear()` draws a straight line between the values on each side of the gap. `series_fill_forward()` repeats the last value before it. Here that was 11, a slightly busy hour, so the second estimate is higher. Both are guesses, so report them as a range.

Three rules keep you out of trouble:

- **Use `null` as the default, not 0.** The fill functions replace `null` unless you tell them otherwise. A 0 looks like a real measurement to them.
- **Never fill before you look for gaps.** You'd be painting over the thing you came to find.
- **Don't leave holes in a list you want to calculate with.** Most `series_` functions can't handle `null`. `series_stats()` and `series_fir()` give you `null` for the whole list if there's one hole in it. Fill the holes, or keep the default at 0. (`series_stats()` skips them if you pass `true` as its second argument.)

</details>

## Tune it

- **The length of the window.** Four hours suits servers that log about nine events an hour, and it also decides how short a silence you can see. We blanked out a few hours on all 200 servers, at nine different times. A gap of 4 hours was always caught, 3 hours on about 160 servers and 2 hours on about 6. A busier server can use one or two. If a server averages less than about four events an hour, use a longer window or leave it out.
- **The threshold.** At 25% of usual you get one server. At 40% you get 5, and at 50% you get 41, and all the extra ones are ordinary slow patches.
- **Long outages.** The gap is part of the average it's compared to. Fourteen hours in a month barely moves it. After two silent weeks, measure "usual" on an earlier period instead.
- **Many servers at once.** If 40 servers go quiet in the same hour, suspect the network or the log pipeline before you suspect 40 attackers. The production query counts them.
- **New servers.** The empty weeks before a server was built aren't an outage, but they do pull its average down.

## Take it to production

```SQL
let Start = bin(ago(30d), 1h);
let End = bin(now(), 1h);
let Servers = DeviceInfo
    | where Timestamp > ago(30d)
    | summarize arg_max(Timestamp, DeviceType, OnboardingStatus) by DeviceId
    | where DeviceType =~ "Server" and OnboardingStatus == "Onboarded"
    | project DeviceId;
let Quiet = materialize(
    DeviceProcessEvents
    | where Timestamp between (Start .. End) and DeviceId in (Servers)
    | make-series Events = count() default = 0 on Timestamp from Start to End step 1h by DeviceId
    | extend Usual = todouble(series_stats_dynamic(Events).avg), Rolling = series_fir(Events, dynamic([1, 1, 1, 1]))
    | where Usual >= 4
    | mv-expand Timestamp to typeof(datetime), Rolling to typeof(real)
    | where Timestamp > ago(1d) and Rolling < 0.25 * Usual
    | summarize QuietHours = count(), FirstQuiet = min(Timestamp), LastQuiet = max(Timestamp), Usual = round(take_any(Usual), 1) by DeviceId);
let ServersQuiet = toscalar(Quiet | count);
DeviceProcessEvents
| where Timestamp between (Start .. End) and DeviceId in ((Quiet | project DeviceId))
| join kind=inner Quiet on DeviceId
| where Timestamp < FirstQuiet
| summarize arg_max(Timestamp, ReportId, DeviceName), take_any(QuietHours, FirstQuiet, LastQuiet, Usual) by DeviceId
| extend ServersQuiet
```

What changed from the lab version:

- `ago()` and `now()` replace the fixed dates, and only hours from the last day can alert. The rest of the 30 days is there for `Usual`.
- `DeviceInfo` says which devices are servers, so you don't have to rely on names. The lab doesn't have that table.
- `Usual >= 4` leaves out servers that are too quiet to judge.
- It returns the last event **before** the silence, because the silence itself has no event to return. That's also where you want to start reading the device timeline.
- `ServersQuiet` counts the servers that went quiet. [Module 1](/courses/advanced-kql/01-toscalar-and-materialize/) explains `toscalar()` and `materialize()`.

Before you turn it on:

- **Schedule it every 24 hours** ([why](/courses/advanced-kql/01-toscalar-and-materialize/#take-it-to-production)). The same section explains why a little overlap between runs helps when events arrive late.
- **Pair it with a fast check.** The `max(Timestamp)` query can run every hour. It looks back only four hours, so alert at one or two hours of silence, while the last event is still in view.
- **Check your event volume first.** Microsoft says that Defender for Endpoint limits data collection to reduce noise, so look at what a normal hour is for your servers before you pick a minimum.
- **Defender has its own health status.** A device counts as **Inactive** after more than seven days without a signal. A 14-hour gap is far too short to show up there.

## Your turn

Every server in Contoso runs a monitoring agent, `healthagent.exe`, which connects to the same place every 15 minutes. That's a heartbeat, and a heartbeat is a much better silence detector than a random mix of processes.

1. Build a series of `healthagent.exe` connections in `DeviceNetworkEvents` for each server. Which step size lets you treat **one** empty slot as a problem?
2. Which servers missed a heartbeat this month?
3. How much sooner could this alert than the rule in step 2?

<details>
<summary>Show the answer</summary>

```SQL
DeviceNetworkEvents
| where InitiatingProcessFileName == "healthagent.exe"
| make-series Beats = count() default = 0 on Timestamp from datetime(2026-11-01) to datetime(2026-12-01) step 30m by DeviceName
| mv-expand Timestamp to typeof(datetime), Beats to typeof(long)
| where Beats == 0
| summarize MissedSlots = count(), First = min(Timestamp), Last = max(Timestamp) by DeviceName
```

| DeviceName | MissedSlots | First | Last |
| --- | ---: | --- | --- |
| srv-app12.contoso.com | 28 | 24 Nov 14:00 | 25 Nov 03:30 |

Use 30 minutes. Each slot then holds two heartbeats, so a small delay can't empty it. With a 15-minute step, srv-sql23 shows up with 654 empty slots, and nothing is wrong with it. Its heartbeats land right on the edge of a slot, so a slip of a second puts two in one slot and none in the next.

There were 288,000 slots for the 200 servers, and only 28 were empty. All 28 are the outage, with exact edges. No averages and no thresholds.

This could alert at 14:30. The rolling average crossed its line at 17:00. If you have something regular to listen for, listen to that first, and keep the rolling average for logs that don't have a heartbeat.

</details>

## Read more

- [make-series](https://learn.microsoft.com/kusto/query/make-series-operator), [series_stats()](https://learn.microsoft.com/kusto/query/series-stats-function), [series_fir()](https://learn.microsoft.com/kusto/query/series-fir-function), [series_fill_linear()](https://learn.microsoft.com/kusto/query/series-fill-linear-function) and [series_fill_forward()](https://learn.microsoft.com/kusto/query/series-fill-forward-function) on Microsoft Learn
- [Fix unhealthy sensors in Defender for Endpoint](https://learn.microsoft.com/defender-endpoint/fix-unhealthy-sensors)

---

This page and its files are on [GitHub](https://github.com/AttacktheSOC/advanced-kql-for-security/tree/main/lessons/05-time-as-a-series).
