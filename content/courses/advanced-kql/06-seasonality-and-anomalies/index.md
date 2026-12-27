+++
title = "Module 6: Know what normal looks like at 3 a.m. with series_decompose_anomalies()"
description = "Learn every user's weekly rhythm and catch an attacker reading mail at 3 a.m."
weight = 60
tags = ["KQL", "Advanced KQL"]
authors = ["Dylan Tenebruso"]
showTableOfContents = true
showDate = false
invertPagination = true
summary = "Learn every user's weekly rhythm and catch an attacker reading mail at 3 a.m."
draft = false
+++

- **You'll find:** an attacker reading a mailbox at night, at less than half the volume its owner reaches by day.
- **Functions:** `make-series`, `series_decompose_anomalies()`, `series_periods_detect()`, `series_pow()`, `series_multiply()`
- **Table:** `CloudAppEvents`
- **Before you start:** [set up your lab](/courses/advanced-kql/setup/). [Module 5](/courses/advanced-kql/05-time-as-a-series/) explains `make-series` and `mv-expand`. [Module 1](/courses/advanced-kql/01-toscalar-and-materialize/) helps but isn't required.

## The situation

In module 1, an attacker guessed Rosa's password. Rosa works in Finance in Denver and lives in Outlook. If someone else is reading that mailbox, how would you know?

The intermediate answer is a volume threshold on `MailItemsAccessed`. Rosa's busiest hour this month had 69 reads. The attacker reads 24 an hour, and even with Rosa's own reads added, those hours never go above 28. **Any threshold high enough to leave Rosa alone will never see the attacker.**

So you get smarter and look only at night. Denver is seven hours behind UTC, so 01:00 to 04:00 there is 08:00 to 11:00 UTC:

```SQL
CloudAppEvents
| where ActionType == "MailItemsAccessed" and hourofday(Timestamp) between (8 .. 10)
| summarize Reads = count() by AccountId, Hour = bin(Timestamp, 1h)
| where Reads >= 20
| summarize Hours = count(), Busiest = max(Reads) by AccountId
| order by Hours desc
```

| AccountId | Hours | Busiest |
| --- | ---: | ---: |
| gavin.ibarra@contoso.com | 30 | 41 |
| liam.hayes@contoso.com | 15 | 36 |
| rosa.larson@contoso.com | 9 | 28 |
| keira.vega@contoso.com | 3 | 20 |
| victor.gupta@contoso.com | 2 | 21 |

Rosa is in there, but in third place. It's also only night in Denver. In London it's the middle of the morning, so you'd need a different rule for every city, and another for everyone who works odd hours.

What you want is a rule that learns each person's own week and tells you when they break from it.

## When to use it

| Reach for | When | Security example |
| --- | --- | --- |
| `series_decompose_anomalies()` | Activity follows a rhythm and you want to know when it breaks | Mailbox reads at 3 a.m., a service account that's suddenly busy on Sunday |
| `series_periods_detect()` | You want to know whether there is a rhythm, and how long it is | Is this nightly job really nightly? Does this traffic repeat? |

[Module 2](/courses/advanced-kql/02-what-normal-looks-like/) also compares people to their own past. The difference is the size of the slot. **To compare days against days, use module 2. To compare each hour against the same hour of the week, use this one.** Someone who works at the wrong time but reads a normal amount has a perfectly ordinary day in module 2.

### When not to use it

- **You have less than about three full cycles.** For a weekly rhythm that means three weeks. With two, the function can't tell the pattern from the exception.
- **The activity is rare.** If something happens twice a month, there's no rhythm to learn. Look for the first time it happened instead, as in [module 4](/courses/advanced-kql/04-rare-and-first-seen/).
- **You want the first bad event quickly.** This needs weeks of history, so in practice it's a daily rule. Use a simpler rule for fast alerts and this one for what they miss.
- **The change is slow.** An attacker who takes a little more each day becomes part of the pattern. That calls for a trend line, which is [module 7](/courses/advanced-kql/07-slow-changes/).

## How it works

`series_decompose_anomalies()` splits a line of numbers into three parts:

1. **The rhythm.** With a weekly rhythm it takes every Tuesday at 09:00 and uses the median. One bad Tuesday out of four doesn't move the median much, so an attack doesn't teach the model that it's normal.
2. **The trend.** The overall level.
3. **Whatever is left over.** This is called the residual, and it's what didn't fit.

Then it looks at all the leftovers and flags the ones that are far outside the usual range.

It gives you back three lists of the same length: a flag for each point (`1` too high, `-1` too low, `0` fine), a score, and the expected value.

{{< chart >}}
type: 'bar',
data: {"labels": ["Mon 16 Nov 00:00", "Mon 16 Nov 01:00", "Mon 16 Nov 02:00", "Mon 16 Nov 03:00", "Mon 16 Nov 04:00", "Mon 16 Nov 05:00", "Mon 16 Nov 06:00", "Mon 16 Nov 07:00", "Mon 16 Nov 08:00", "Mon 16 Nov 09:00", "Mon 16 Nov 10:00", "Mon 16 Nov 11:00", "Mon 16 Nov 12:00", "Mon 16 Nov 13:00", "Mon 16 Nov 14:00", "Mon 16 Nov 15:00", "Mon 16 Nov 16:00", "Mon 16 Nov 17:00", "Mon 16 Nov 18:00", "Mon 16 Nov 19:00", "Mon 16 Nov 20:00", "Mon 16 Nov 21:00", "Mon 16 Nov 22:00", "Mon 16 Nov 23:00", "Tue 17 Nov 00:00", "Tue 17 Nov 01:00", "Tue 17 Nov 02:00", "Tue 17 Nov 03:00", "Tue 17 Nov 04:00", "Tue 17 Nov 05:00", "Tue 17 Nov 06:00", "Tue 17 Nov 07:00", "Tue 17 Nov 08:00", "Tue 17 Nov 09:00", "Tue 17 Nov 10:00", "Tue 17 Nov 11:00", "Tue 17 Nov 12:00", "Tue 17 Nov 13:00", "Tue 17 Nov 14:00", "Tue 17 Nov 15:00", "Tue 17 Nov 16:00", "Tue 17 Nov 17:00", "Tue 17 Nov 18:00", "Tue 17 Nov 19:00", "Tue 17 Nov 20:00", "Tue 17 Nov 21:00", "Tue 17 Nov 22:00", "Tue 17 Nov 23:00", "Wed 18 Nov 00:00", "Wed 18 Nov 01:00", "Wed 18 Nov 02:00", "Wed 18 Nov 03:00", "Wed 18 Nov 04:00", "Wed 18 Nov 05:00", "Wed 18 Nov 06:00", "Wed 18 Nov 07:00", "Wed 18 Nov 08:00", "Wed 18 Nov 09:00", "Wed 18 Nov 10:00", "Wed 18 Nov 11:00", "Wed 18 Nov 12:00", "Wed 18 Nov 13:00", "Wed 18 Nov 14:00", "Wed 18 Nov 15:00", "Wed 18 Nov 16:00", "Wed 18 Nov 17:00", "Wed 18 Nov 18:00", "Wed 18 Nov 19:00", "Wed 18 Nov 20:00", "Wed 18 Nov 21:00", "Wed 18 Nov 22:00", "Wed 18 Nov 23:00", "Thu 19 Nov 00:00", "Thu 19 Nov 01:00", "Thu 19 Nov 02:00", "Thu 19 Nov 03:00", "Thu 19 Nov 04:00", "Thu 19 Nov 05:00", "Thu 19 Nov 06:00", "Thu 19 Nov 07:00", "Thu 19 Nov 08:00", "Thu 19 Nov 09:00", "Thu 19 Nov 10:00", "Thu 19 Nov 11:00", "Thu 19 Nov 12:00", "Thu 19 Nov 13:00", "Thu 19 Nov 14:00", "Thu 19 Nov 15:00", "Thu 19 Nov 16:00", "Thu 19 Nov 17:00", "Thu 19 Nov 18:00", "Thu 19 Nov 19:00", "Thu 19 Nov 20:00", "Thu 19 Nov 21:00", "Thu 19 Nov 22:00", "Thu 19 Nov 23:00", "Fri 20 Nov 00:00", "Fri 20 Nov 01:00", "Fri 20 Nov 02:00", "Fri 20 Nov 03:00", "Fri 20 Nov 04:00", "Fri 20 Nov 05:00", "Fri 20 Nov 06:00", "Fri 20 Nov 07:00", "Fri 20 Nov 08:00", "Fri 20 Nov 09:00", "Fri 20 Nov 10:00", "Fri 20 Nov 11:00", "Fri 20 Nov 12:00", "Fri 20 Nov 13:00", "Fri 20 Nov 14:00", "Fri 20 Nov 15:00", "Fri 20 Nov 16:00", "Fri 20 Nov 17:00", "Fri 20 Nov 18:00", "Fri 20 Nov 19:00", "Fri 20 Nov 20:00", "Fri 20 Nov 21:00", "Fri 20 Nov 22:00", "Fri 20 Nov 23:00", "Sat 21 Nov 00:00", "Sat 21 Nov 01:00", "Sat 21 Nov 02:00", "Sat 21 Nov 03:00", "Sat 21 Nov 04:00", "Sat 21 Nov 05:00", "Sat 21 Nov 06:00", "Sat 21 Nov 07:00", "Sat 21 Nov 08:00", "Sat 21 Nov 09:00", "Sat 21 Nov 10:00", "Sat 21 Nov 11:00", "Sat 21 Nov 12:00", "Sat 21 Nov 13:00", "Sat 21 Nov 14:00", "Sat 21 Nov 15:00", "Sat 21 Nov 16:00", "Sat 21 Nov 17:00", "Sat 21 Nov 18:00", "Sat 21 Nov 19:00", "Sat 21 Nov 20:00", "Sat 21 Nov 21:00", "Sat 21 Nov 22:00", "Sat 21 Nov 23:00", "Sun 22 Nov 00:00", "Sun 22 Nov 01:00", "Sun 22 Nov 02:00", "Sun 22 Nov 03:00", "Sun 22 Nov 04:00", "Sun 22 Nov 05:00", "Sun 22 Nov 06:00", "Sun 22 Nov 07:00", "Sun 22 Nov 08:00", "Sun 22 Nov 09:00", "Sun 22 Nov 10:00", "Sun 22 Nov 11:00", "Sun 22 Nov 12:00", "Sun 22 Nov 13:00", "Sun 22 Nov 14:00", "Sun 22 Nov 15:00", "Sun 22 Nov 16:00", "Sun 22 Nov 17:00", "Sun 22 Nov 18:00", "Sun 22 Nov 19:00", "Sun 22 Nov 20:00", "Sun 22 Nov 21:00", "Sun 22 Nov 22:00", "Sun 22 Nov 23:00"], "datasets": [{"label": "Reads", "data": [0, 1, 4, 0, 2, 0, 0, 2, 1, 0, 0, 1, 0, 0, 7, 35, 51, 41, 61, 26, 50, 37, 40, 38, 25, 13, 8, 4, 1, 1, 1, 1, 1, 1, 0, 0, 2, 3, 11, 25, 49, 44, 49, 27, 47, 49, 46, 41, 18, 5, 4, 5, 6, 3, 1, 1, 4, 0, 2, 1, 2, 3, 11, 26, 47, 65, 50, 34, 41, 64, 41, 33, 25, 10, 7, 6, 3, 1, 0, 2, null, null, null, 0, 1, 3, 11, 25, 51, 54, 45, 23, 36, 40, 40, 51, 24, 19, 10, 7, 8, 3, 1, 0, null, null, null, 0, 2, 2, 9, 31, 46, 53, 49, 25, 57, 47, 47, 30, 20, 9, 5, 9, 2, 3, 4, 0, null, null, null, 0, 0, 0, 4, 2, 3, 7, 6, 6, 3, 6, 2, 3, 3, 3, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 3, 4, 10, 5, 4, 1, 7, 6, 6], "backgroundColor": "#257de0", "borderWidth": 0, "grouped": false, "barPercentage": 0.9, "categoryPercentage": 1, "order": 2}, {"label": "Flagged reads", "data": [null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, 25, 24, 25, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, 27, 28, 24, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, 24, 24, 24, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null], "backgroundColor": "#f47230", "borderWidth": 0, "grouped": false, "barPercentage": 0.9, "categoryPercentage": 1, "order": 2}, {"type": "line", "label": "Expected", "data": [1.0, 0.0, 1.0, 1.0, 0.0, 0.0, 0.0, 0.0, 1.0, 0.0, 1.0, 1.0, 1.0, 2.9, 11.9, 30.8, 50.7, 46.8, 50.7, 30.8, 37.8, 44.8, 42.8, 42.8, 18.9, 12.9, 7.4, 4.9, 2.9, 3.4, 1.4, 1.4, 1.8, 1.0, 0.2, 0.2, 0.5, 2.9, 9.3, 26.3, 55.0, 46.2, 41.8, 28.8, 47.7, 45.3, 44.2, 39.8, 15.3, 7.9, 7.4, 5.9, 3.9, 1.0, 1.0, 1.0, 0.7, 0.0, 0.2, 1.0, 1.9, 2.9, 11.9, 25.3, 38.6, 52.7, 48.7, 35.3, 42.3, 52.7, 47.3, 31.3, 21.2, 9.9, 6.9, 6.9, 1.4, 1.4, 0.0, 0.2, 0.2, 0.2, 2.4, 0.5, 0.2, 3.9, 10.4, 22.8, 46.1, 48.6, 45.8, 28.0, 37.8, 40.3, 39.8, 40.3, 17.3, 9.9, 6.3, 6.4, 2.4, 2.4, 0.2, 0.0, 0.2, 0.2, 1.0, 0.0, 0.5, 1.4, 7.9, 25.3, 46.7, 51.7, 50.2, 24.8, 45.2, 42.7, 43.2, 33.7, 18.3, 8.4, 5.9, 6.4, 3.7, 1.8, 0.0, 0.0, 0.0, 0.0, 0.2, 0.0, 0.0, 0.0, 0.5, 2.4, 7.9, 6.9, 6.9, 4.4, 4.4, 6.4, 3.4, 2.9, 2.9, 1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 1.0, 1.9, 2.9, 6.9, 3.9, 4.9, 3.9, 3.9, 3.9, 5.9, 4.9], "borderColor": "#8a8a8a", "backgroundColor": "#8a8a8a", "borderWidth": 2, "pointRadius": 0, "order": 1}]},
options: {
  animation: false,
  interaction: { mode: 'index', intersect: false },
  plugins: { title: { display: true, color: document.documentElement.classList.contains('dark') ? '#d4d4d4' : '#525252', text: "Rosa's mailbox reads, per hour (UTC)" }, legend: { labels: { color: document.documentElement.classList.contains('dark') ? '#d4d4d4' : '#525252' } }, tooltip: { filter: (item) => item.raw !== null } },
  scales: {
    x: { grid: { display: false }, ticks: { color: document.documentElement.classList.contains('dark') ? '#d4d4d4' : '#525252', autoSkip: false, maxRotation: 0, callback: (value) => ({"12": "Mon 16 Nov", "36": "Tue 17 Nov", "60": "Wed 18 Nov", "84": "Thu 19 Nov", "108": "Fri 20 Nov", "132": "Sat 21 Nov", "156": "Sun 22 Nov"})[value] ?? null } },
    y: { grid: { color: document.documentElement.classList.contains('dark') ? '#404040' : '#e5e5e5' }, ticks: { color: document.documentElement.classList.contains('dark') ? '#d4d4d4' : '#525252' }, beginAtZero: true, max: 80 }
  }
}
{{< /chart >}}

<p class="text-sm text-neutral">Rosa's mailbox reads per hour from 16 to 22 November, with the expected level. Daytime reaches 40 to 65. On 19, 20 and 21 November, reads between 08:00 and 11:00 UTC jump to about 25 when almost none are expected.</p>

The three small bumps are the attacker. They're much lower than the days around them, and that is exactly why a threshold can't see them.

## Build it step by step

### Step 1: Turn events into a series

```SQL
CloudAppEvents
| where ActionType == "MailItemsAccessed" and AccountId == "rosa.larson@contoso.com"
| make-series Reads = count() default = 0 on Timestamp from datetime(2026-11-01) to datetime(2026-12-01) step 1h
| render timechart
```

Use `make-series` and not `summarize ... by bin()`, because `summarize` has no row for an empty hour, and here the quiet hours are the whole point.

### Step 2: Get the rhythm right

Most examples you'll find use a daily rhythm: 24 one-hour bins. Try it:

```SQL
CloudAppEvents
| where ActionType == "MailItemsAccessed" and AccountId == "rosa.larson@contoso.com"
| make-series Reads = count() default = 0 on Timestamp from datetime(2026-11-01) to datetime(2026-12-01) step 1h
| extend (Flag, Score, Expected) = series_decompose_anomalies(Reads, 3, 24, "avg")
| mv-expand Timestamp to typeof(datetime), Reads to typeof(long), Flag to typeof(int), Score to typeof(real), Expected to typeof(real)
| where Flag == 1
```

The function takes the series and three settings:

- **`3`** is the threshold: how far outside the usual range a leftover must be before it's flagged. A higher number means fewer flags.
- **`24`** is the length of the rhythm, counted in bins. The bins are one hour, so 24 is a day.
- **`"avg"`** is how to work out the trend. It means one average level for the whole month. If you expect the level to climb or fall steadily, `"linefit"` draws a sloping line instead.

The names on the left, `(Flag, Score, Expected)`, are your own names for the three lists that come back.

You get nothing back. **Zero rows, with an attacker in the mailbox.**

The query ran fine, which makes this a nasty way to fail. Rosa barely works at weekends. A daily rhythm expects a Saturday to look like a Tuesday, so every weekend is wildly wrong. The function decides that being wildly wrong is normal here, and stops being surprised by anything.

Ask the data what its rhythm is:

```SQL
CloudAppEvents
| where ActionType == "MailItemsAccessed" and AccountId == "rosa.larson@contoso.com"
| make-series Reads = count() default = 0 on Timestamp from datetime(2026-11-01) to datetime(2026-12-01) step 1h
| extend (Periods, Strength) = series_periods_detect(Reads, 4.0, 200.0, 2)
| project Periods, Strength
```

| Periods | Strength |
| --- | --- |
| [168, 24] | [0.80, 0.74] |

The settings are the shortest period to look for, the longest one, and how many to return at most, so `4.0, 200.0, 2` means "the best two between 4 and 200 bins". Four bins is the shortest it can find, and 200 leaves some room above a week. A strength of 1 is a perfect repeat, and 0 is none.

The strongest rhythm is 168 hours, which is one week. Change `24` to `168` in the query above and run it again. Now you get 22 hours. Nine of them are the attacker.

### Step 3: Stop busy hours from shouting

The other 13 are ordinary working hours, such as 65 reads when 46 were expected.

Look at what's going on. When you expect 50 reads, getting 60 is nothing special. When you expect 0, getting 25 is very strange. Counts wobble more when they're bigger, but the function uses one yardstick for the whole month. The busy hours stretch it, and then they trip over it too.

The fix is one line: **take the square root of the count first.** For counts of independent events, the square root wobbles by about the same amount whether you expect 5 or 500. Doubling it makes that wobble about 1, so differences are easy to read. `series_pow(Reads, 0.5)` takes the square root of every number in the list (a power of 0.5 is a square root), and `series_multiply(2, ...)` doubles them all.

```SQL
CloudAppEvents
| where ActionType == "MailItemsAccessed" and AccountId == "rosa.larson@contoso.com"
| make-series Reads = count() default = 0 on Timestamp from datetime(2026-11-01) to datetime(2026-12-01) step 1h
| extend Steady = series_multiply(2, series_pow(Reads, 0.5))
| extend (Flag, Score, Baseline) = series_decompose_anomalies(Steady, 3, 168, "avg")
| mv-expand Timestamp to typeof(datetime), Reads to typeof(long), Flag to typeof(int), Score to typeof(real), Baseline to typeof(real)
| extend Expected = round(pow(max_of(Baseline, 0.0) / 2, 2), 1)
| where Flag == 1
| project Timestamp, Reads, Expected, Score = round(Score, 1)
```

| Timestamp | Reads | Expected | Score |
| --- | ---: | ---: | ---: |
| 19 Nov 08:00 | 25 | 0.2 | 7.1 |
| 19 Nov 09:00 | 24 | 0.2 | 6.9 |
| 19 Nov 10:00 | 25 | 2.4 | 5.1 |
| 20 Nov 08:00 | 27 | 0.2 | 7.5 |
| 20 Nov 09:00 | 28 | 0.2 | 7.7 |
| 20 Nov 10:00 | 24 | 1.0 | 6.0 |
| 21 Nov 08:00 | 24 | 0.0 | 7.9 |
| 21 Nov 09:00 | 24 | 0.0 | 7.9 |
| 21 Nov 10:00 | 24 | 0.2 | 6.9 |

Nine rows. Three hours on each of three nights, all of them the attacker, and not one working hour. `Expected` turns the baseline back into a number of emails that an analyst can read.

### Step 4: Run it for everyone

You won't know it's Rosa next time. Add `by AccountId`, and every person gets their own baseline:

```SQL
CloudAppEvents
| where ActionType == "MailItemsAccessed"
| make-series Reads = count() default = 0 on Timestamp from datetime(2026-11-01) to datetime(2026-12-01) step 1h by AccountId
| extend Steady = series_multiply(2, series_pow(Reads, 0.5))
| extend (Flag, Score, Baseline) = series_decompose_anomalies(Steady, 3, 168, "avg")
| mv-expand Timestamp to typeof(datetime), Reads to typeof(long), Flag to typeof(int), Score to typeof(real), Baseline to typeof(real)
| extend Expected = pow(max_of(Baseline, 0.0) / 2, 2)
| where Flag == 1 and Reads - Expected >= 10
| summarize Hours = count(), Reads = sum(Reads), Expected = round(sum(Expected), 1), TopScore = round(max(Score), 1) by AccountId, Day = bin(Timestamp, 1d)
| where Hours >= 2
| order by Day asc
```

| AccountId | Day | Hours | Reads | Expected | TopScore |
| --- | --- | ---: | ---: | ---: | ---: |
| rosa.larson@contoso.com | 19 Nov | 3 | 74 | 2.9 | 7.1 |
| rosa.larson@contoso.com | 20 Nov | 3 | 79 | 1.4 | 7.7 |
| rosa.larson@contoso.com | 21 Nov | 3 | 72 | 0.2 | 7.9 |

That's 1,000 mailboxes for a month, and only the compromised one comes back. You didn't type a name, a city or an office hour.

The last two filters matter as much as the math. This is what each layer does across all 1,000 mailboxes:

| Rule | Hours flagged | People flagged |
| --- | ---: | ---: |
| Default settings on raw counts | 30,164 | 1,000 |
| Weekly rhythm, threshold 3 | 12,956 | 1,000 |
| Add the square root | 1,366 | 564 |
| Add "at least 10 more reads than expected" | 22 | 14 |
| Add "at least 2 hours on the same day" | 9 | 1 |

A score tells you something is **unusual**. It doesn't tell you it's **big enough to care about**, or that it **lasted**. Always ask for all three.

### Step 5: Check who it was

```SQL
CloudAppEvents
| where AccountId == "rosa.larson@contoso.com"
| summarize Events = count(), First = min(Timestamp), Last = max(Timestamp), Actions = make_set(ActionType) by IPAddress, CountryCode
| order by First asc
```

Two addresses in the US have been there all month. The third is `198.19.203.77` in the Netherlands. It shows up on 18 November at 05:38, and its first action is `New-InboxRule`. Then it reads 216 items over three nights.

A rule for new countries might have caught this one too. The anomaly didn't need it, so it still works when the attacker rents an address in Rosa's own city.

## Tune it

- **Threshold.** The default is 1.5, which also flags mild anomalies. Start at 3 for detections.
- **Too few cycles.** With 30 days you get four of each weekday, and that's close to the minimum. If you have 90 days in Microsoft Sentinel, use them.
- **Accounts and logs with a short history.** This rule needs a full window. When we ran the production query with only 9 to 12 days of data, it flagged 25 to 35 harmless people a day. With 19 or 20 days it was quiet, and missed the first two nights of this attack. Don't rely on it until the window is full.
- **Public holidays.** They look like a strange Thursday. Thanksgiving is in this data. Quiet days only create low flags (`-1`), so `Flag == 1` ignores them.
- **Long attacks.** An attacker who is there every night for three weeks out of four becomes the median. Run the rule often enough to catch the first nights.
- **Vacation.** Someone who's away for two weeks makes their own baseline too low, and gets flagged when they come back. The `Hours >= 2` filter won't save you there, so check for it when you triage.

## Take it to production

`CloudAppEvents` is in advanced hunting if you use Microsoft Defender for Cloud Apps with the Microsoft 365 connector turned on.

```SQL
let Lookback = 30d;
let Start = bin(ago(Lookback), 1h);
let End = bin(now(), 1h);
let Reads_ = materialize(
    CloudAppEvents
    | where Timestamp between (Start .. End)
    | where ActionType == "MailItemsAccessed" and isnotempty(AccountObjectId)
    | project Timestamp, ReportId, AccountObjectId, AccountDisplayName, IPAddress, CountryCode);
let Active = Reads_ | summarize Total = count() by AccountObjectId | where Total >= 100 | project AccountObjectId;
let Anomalies = Reads_
    | where AccountObjectId in (Active)
    | make-series Reads = count() default = 0 on Timestamp from Start to End step 1h by AccountObjectId
    | extend Steady = series_multiply(2, series_pow(Reads, 0.5))
    | extend (Flag, Score, Baseline) = series_decompose_anomalies(Steady, 3, 168, "avg")
    | mv-expand Timestamp to typeof(datetime), Reads to typeof(long), Flag to typeof(int), Score to typeof(real), Baseline to typeof(real)
    | where Timestamp > ago(1d) and Flag == 1
    | extend Expected = pow(max_of(Baseline, 0.0) / 2, 2)
    | where Reads - Expected >= 10
    | summarize Hours = count(), Reads = sum(Reads), Expected = round(sum(Expected), 1), TopScore = round(max(Score), 1), FirstHour = min(Timestamp), LastHour = max(Timestamp) by AccountObjectId
    | where Hours >= 2;
Reads_
| join kind=inner Anomalies on AccountObjectId
| where Timestamp between (FirstHour .. (LastHour + 1h))
| summarize arg_max(Timestamp, ReportId, AccountDisplayName), IPs = make_set(IPAddress, 20), Countries = make_set(CountryCode, 20), take_any(Hours, Reads, Expected, TopScore) by AccountObjectId
```

What changed from the lab version:

- `ago()` and `now()` replace the fixed dates, and only hours from the last day can alert. The rest of the 30 days teaches the rhythm.
- `Active` drops accounts with fewer than 100 reads, because they don't have a rhythm yet.
- The last part goes back to the events, so that each alert has a real `Timestamp` and `ReportId`, plus the addresses and countries seen between the first and last flagged hour.
- `Reads_` is used three times, so it's in `materialize()` ([module 1](/courses/advanced-kql/01-toscalar-and-materialize/)).

Before you turn it on:

- **Schedule it every 24 hours** ([why](/courses/advanced-kql/01-toscalar-and-materialize/#take-it-to-production)). The same section explains why a little overlap between runs helps when events arrive late.
- **Check who is audited.** Microsoft says that `MailItemsAccessed` is on by default for users with an E3 or E5 license. A mailbox without one may be silent and not quiet.
- **Rows aren't emails.** Microsoft groups the individual messages opened within two minutes into one `MailItemsAccessed` record, and a desktop Outlook sync is logged by folder. The rhythm still shows, but don't report `Reads` as a number of messages. Tune the "10 more than expected" filter to your own data.
- **Look at the access type when you triage.** A sync can mean that the attacker has a copy of the whole folder.

## Your turn

`gavin.ibarra@contoso.com` was at the top of the list in our first query, with more night-time reading than Rosa. The rule from step 4 didn't flag Gavin at all.

1. Prove that Gavin's night-time activity is a routine. How often does it repeat, and how strong is the pattern?
2. What is doing it?
3. An attacker who knows about this job could hide in it. What would you check to catch that?

<details>
<summary>Show the answer</summary>

```SQL
CloudAppEvents
| where ActionType == "MailItemsAccessed" and AccountId == "gavin.ibarra@contoso.com"
| make-series Reads = count() default = 0 on Timestamp from datetime(2026-11-01) to datetime(2026-12-01) step 1h
| extend (Period, Strength) = series_periods_detect(Reads, 4.0, 200.0, 1)
| project Period, Strength
```

It repeats every 24 hours with a strength of 0.98 out of 1. People are never that regular. Rosa's strongest pattern scores 0.80.

```SQL
CloudAppEvents
| where ActionType == "MailItemsAccessed" and AccountId == "gavin.ibarra@contoso.com" and hourofday(Timestamp) == 9
| summarize Reads = count(), Days = dcount(bin(Timestamp, 1d)) by UserAgent, IPAddress
```

It's `MailArchiver/2.1`, running from the Denver office address at 09:00 UTC on all 30 days, with 40 reads each time. The function learned it, so it doesn't alert. You never had to write an exclusion, and that's a big deal, because exclusions are where attackers like to live.

To catch someone hiding in it, check that the **client and address** in that hour are the ones you know. A nightly job that suddenly comes from a second address is worth a call, even when the volume looks right.

</details>

## Read more

- [series_decompose_anomalies()](https://learn.microsoft.com/kusto/query/series-decompose-anomalies-function), [series_periods_detect()](https://learn.microsoft.com/kusto/query/series-periods-detect-function) and [make-series](https://learn.microsoft.com/kusto/query/make-series-operator) on Microsoft Learn
- [Use MailItemsAccessed to investigate compromised accounts](https://learn.microsoft.com/purview/audit-log-investigate-accounts)

---

This page and its files are on [GitHub](https://github.com/AttacktheSOC/advanced-kql-for-security/tree/main/lessons/06-seasonality-and-anomalies).
