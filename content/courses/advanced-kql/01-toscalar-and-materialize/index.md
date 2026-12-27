+++
title = "Module 1: One number to compare against with toscalar() and materialize()"
description = "Work out what normal is, then find a password spray that a per-IP threshold never sees."
weight = 10
tags = ["KQL", "Advanced KQL"]
authors = ["Dylan Tenebruso"]
showTableOfContents = true
showDate = false
invertPagination = true
summary = "Work out what normal is, then find a password spray that a per-IP threshold never sees."
draft = false
+++

- **You'll find:** a password spray that never trips a per-IP threshold.
- **Functions:** `toscalar()`, `materialize()`, `percentile()`
- **Table:** `SigninLogs`
- **Before you start:** [set up your lab](/courses/advanced-kql/setup/)

## The situation

You have a rule for password sprays. It looks for an IP address that fails to sign in to a lot of accounts in an hour. Most of us have written some version of this:

```SQL
SigninLogs
| where ResultType in ("50126", "50053")
| summarize Users = dcount(UserPrincipalName) by IPAddress, bin(TimeGenerated, 1h)
| where Users >= 30
| summarize HoursFlagged = count(), MostUsers = max(Users) by IPAddress
```

`50126` means the username or password was wrong. `50053` means the account was locked after too many wrong passwords, or the sign-in was blocked because it came from a malicious IP address. A spray can cause both, so count both. Run it, and you get three addresses:

| IPAddress | HoursFlagged | MostUsers |
| --- | ---: | ---: |
| 203.0.113.10 | 192 | 106 |
| 203.0.113.20 | 170 | 64 |
| 203.0.113.30 | 118 | 46 |

Those are Contoso's three offices. Hundreds of people share each address and some of them mistype their password. You just got 480 alerts for normal life.

It's worse than noisy, though. There **is** a spray in this data and it isn't on the list. The attacker used 40 addresses, and none of them tried more than 14 accounts in an hour. Raise the threshold and you still miss it. Lower it and you drown.

The attacker controls how many attempts come from each address. They can't hide the total. So the better question is: **how many accounts are failing right now across the whole company, and is that normal for us?**

To answer that you need a number for "normal". That's what `toscalar()` is for.

## When to use it

| Reach for | When you need | Security example |
| --- | --- | --- |
| `toscalar()` | One value, worked out from the data, to compare every row against | "Is this hour far above our typical hour?" |
| `toscalar()` | A total to turn counts into percentages | "What share of all failures came from this client?" |
| `toscalar()` with `make_list()` | A short list found by one step and used to filter the next | "Show me everything that happened in the hours we just flagged" |
| `materialize()` | The same intermediate result two or more times in one query | A baseline and a detection that both read the same failures |

### When not to use it

- **Each user, device or IP needs its own normal.** `toscalar()` gives you one value for the whole query. It can't run again for each row, and you'll get the error `can't use '<column>' as it is defined outside its row-context scope`. Use `summarize ... by` and a `join` instead.
- **Normal depends on the time of day.** A single number treats 03:00 and 16:00 the same. If that matters, you want a seasonal baseline, which is [module 6](/courses/advanced-kql/06-seasonality-and-anomalies/).
- **You only use the intermediate result once.** `materialize()` then costs memory and saves nothing.
- **The result is huge.** `materialize()` has a 5 GB cache on each node, shared by every query that is running. Filter and drop columns first, then materialize.

## How it works

`toscalar()` runs a query and hands you back one value: the first column of the first row. Kusto works it out before the main query, so every row is compared to the same number.

`materialize()` runs a query once and keeps the result in memory while the rest of your query uses it. Without it, a `let` statement is only a name for some query text, and Kusto may run that text again every time you mention it.

This is the data you're about to work with. Each bar is one hour, and its height is the number of different accounts that failed to sign in.

{{< chart >}}
type: 'bar',
data: {"labels": ["Sat 14 Nov 00:00", "Sat 14 Nov 01:00", "Sat 14 Nov 02:00", "Sat 14 Nov 03:00", "Sat 14 Nov 04:00", "Sat 14 Nov 05:00", "Sat 14 Nov 06:00", "Sat 14 Nov 07:00", "Sat 14 Nov 08:00", "Sat 14 Nov 09:00", "Sat 14 Nov 10:00", "Sat 14 Nov 11:00", "Sat 14 Nov 12:00", "Sat 14 Nov 13:00", "Sat 14 Nov 14:00", "Sat 14 Nov 15:00", "Sat 14 Nov 16:00", "Sat 14 Nov 17:00", "Sat 14 Nov 18:00", "Sat 14 Nov 19:00", "Sat 14 Nov 20:00", "Sat 14 Nov 21:00", "Sat 14 Nov 22:00", "Sat 14 Nov 23:00", "Sun 15 Nov 00:00", "Sun 15 Nov 01:00", "Sun 15 Nov 02:00", "Sun 15 Nov 03:00", "Sun 15 Nov 04:00", "Sun 15 Nov 05:00", "Sun 15 Nov 06:00", "Sun 15 Nov 07:00", "Sun 15 Nov 08:00", "Sun 15 Nov 09:00", "Sun 15 Nov 10:00", "Sun 15 Nov 11:00", "Sun 15 Nov 12:00", "Sun 15 Nov 13:00", "Sun 15 Nov 14:00", "Sun 15 Nov 15:00", "Sun 15 Nov 16:00", "Sun 15 Nov 17:00", "Sun 15 Nov 18:00", "Sun 15 Nov 19:00", "Sun 15 Nov 20:00", "Sun 15 Nov 21:00", "Sun 15 Nov 22:00", "Sun 15 Nov 23:00", "Mon 16 Nov 00:00", "Mon 16 Nov 01:00", "Mon 16 Nov 02:00", "Mon 16 Nov 03:00", "Mon 16 Nov 04:00", "Mon 16 Nov 05:00", "Mon 16 Nov 06:00", "Mon 16 Nov 07:00", "Mon 16 Nov 08:00", "Mon 16 Nov 09:00", "Mon 16 Nov 10:00", "Mon 16 Nov 11:00", "Mon 16 Nov 12:00", "Mon 16 Nov 13:00", "Mon 16 Nov 14:00", "Mon 16 Nov 15:00", "Mon 16 Nov 16:00", "Mon 16 Nov 17:00", "Mon 16 Nov 18:00", "Mon 16 Nov 19:00", "Mon 16 Nov 20:00", "Mon 16 Nov 21:00", "Mon 16 Nov 22:00", "Mon 16 Nov 23:00", "Tue 17 Nov 00:00", "Tue 17 Nov 01:00", "Tue 17 Nov 02:00", "Tue 17 Nov 03:00", "Tue 17 Nov 04:00", "Tue 17 Nov 05:00", "Tue 17 Nov 06:00", "Tue 17 Nov 07:00", "Tue 17 Nov 08:00", "Tue 17 Nov 09:00", "Tue 17 Nov 10:00", "Tue 17 Nov 11:00", "Tue 17 Nov 12:00", "Tue 17 Nov 13:00", "Tue 17 Nov 14:00", "Tue 17 Nov 15:00", "Tue 17 Nov 16:00", "Tue 17 Nov 17:00", "Tue 17 Nov 18:00", "Tue 17 Nov 19:00", "Tue 17 Nov 20:00", "Tue 17 Nov 21:00", "Tue 17 Nov 22:00", "Tue 17 Nov 23:00", "Wed 18 Nov 00:00", "Wed 18 Nov 01:00", "Wed 18 Nov 02:00", "Wed 18 Nov 03:00", "Wed 18 Nov 04:00", "Wed 18 Nov 05:00", "Wed 18 Nov 06:00", "Wed 18 Nov 07:00", "Wed 18 Nov 08:00", "Wed 18 Nov 09:00", "Wed 18 Nov 10:00", "Wed 18 Nov 11:00", "Wed 18 Nov 12:00", "Wed 18 Nov 13:00", "Wed 18 Nov 14:00", "Wed 18 Nov 15:00", "Wed 18 Nov 16:00", "Wed 18 Nov 17:00", "Wed 18 Nov 18:00", "Wed 18 Nov 19:00", "Wed 18 Nov 20:00", "Wed 18 Nov 21:00", "Wed 18 Nov 22:00", "Wed 18 Nov 23:00", "Thu 19 Nov 00:00", "Thu 19 Nov 01:00", "Thu 19 Nov 02:00", "Thu 19 Nov 03:00", "Thu 19 Nov 04:00", "Thu 19 Nov 05:00", "Thu 19 Nov 06:00", "Thu 19 Nov 07:00", "Thu 19 Nov 08:00", "Thu 19 Nov 09:00", "Thu 19 Nov 10:00", "Thu 19 Nov 11:00", "Thu 19 Nov 12:00", "Thu 19 Nov 13:00", "Thu 19 Nov 14:00", "Thu 19 Nov 15:00", "Thu 19 Nov 16:00", "Thu 19 Nov 17:00", "Thu 19 Nov 18:00", "Thu 19 Nov 19:00", "Thu 19 Nov 20:00", "Thu 19 Nov 21:00", "Thu 19 Nov 22:00", "Thu 19 Nov 23:00"], "datasets": [{"label": "Hour", "data": [54, 38, 25, 33, 17, 15, 6, 9, 12, 13, 9, 10, 10, 7, 6, 21, 26, 23, 19, 10, 23, 23, 13, 12, 7, 6, 7, 10, 4, 9, 17, 6, 11, 16, 12, 15, 6, 14, 18, 19, 28, 18, 25, 13, 17, 19, 25, 29, 30, 60, 53, 64, 44, 44, 50, 61, 77, 99, 77, 72, 56, 75, 103, 140, 167, 141, 141, 80, 120, 140, 112, 128, 79, 79, null, null, null, 104, 60, 74, 98, 89, 86, 67, 61, 72, 95, 111, 156, 163, 122, 116, 113, 110, 113, 117, 89, 79, 75, 69, 54, 57, 56, 72, 76, 86, 79, 75, 52, 66, 90, 123, 162, 146, 114, 109, 109, 125, 103, 112, 80, 64, 77, 71, 48, 52, 61, 63, 85, 90, 89, 66, 58, 84, 103, 126, 156, 160, 135, 94, 111, 118, 109, 120], "backgroundColor": "#257de0", "borderWidth": 0, "grouped": false, "barPercentage": 0.9, "categoryPercentage": 1, "order": 2}, {"label": "Flagged hour", "data": [null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, 288, 354, 339, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null], "backgroundColor": "#f47230", "borderWidth": 0, "grouped": false, "barPercentage": 0.9, "categoryPercentage": 1, "order": 2}]},
options: {
  animation: false,
  interaction: { mode: 'index', intersect: false },
  plugins: { title: { display: true, color: document.documentElement.classList.contains('dark') ? '#d4d4d4' : '#525252', text: "Accounts with a failed sign-in, per hour (UTC)" }, legend: { labels: { color: document.documentElement.classList.contains('dark') ? '#d4d4d4' : '#525252' } }, tooltip: { filter: (item) => item.raw !== null } },
  scales: {
    x: { grid: { display: false }, ticks: { color: document.documentElement.classList.contains('dark') ? '#d4d4d4' : '#525252', autoSkip: false, maxRotation: 0, callback: (value) => ({"12": "Sat 14 Nov", "36": "Sun 15 Nov", "60": "Mon 16 Nov", "84": "Tue 17 Nov", "108": "Wed 18 Nov", "132": "Thu 19 Nov"})[value] ?? null } },
    y: { grid: { color: document.documentElement.classList.contains('dark') ? '#404040' : '#e5e5e5' }, ticks: { color: document.documentElement.classList.contains('dark') ? '#d4d4d4' : '#525252' }, beginAtZero: true, max: 400 }
  }
}
{{< /chart >}}

<p class="text-sm text-neutral">Accounts with a failed sign-in per hour from 14 to 19 November. Weekday hours peak at up to 167. Three hours early on 17 November reach 288, 354 and 339.</p>

You can see the attack straight away. Now let's teach the query to see it.

## Build it step by step

### Step 1: Get one number

```SQL
let Hourly = SigninLogs
    | where ResultType in ("50126", "50053")
    | summarize Users = dcount(UserPrincipalName) by Hour = bin(TimeGenerated, 1h);
let Typical = toscalar(Hourly | summarize percentile(Users, 50));
Hourly
| extend Typical, TimesTypical = round(1.0 * Users / Typical, 1)
| top 5 by Users
```

| Hour | Users | Typical | TimesTypical |
| --- | ---: | ---: | ---: |
| 17 Nov 03:00 | 354 | 67 | 5.3 |
| 17 Nov 04:00 | 339 | 67 | 5.1 |
| 17 Nov 02:00 | 288 | 67 | 4.3 |
| 13 Nov 16:00 | 192 | 67 | 2.9 |
| 20 Nov 16:00 | 190 | 67 | 2.8 |

The **median** hour, the one in the middle when you sort them all, has 67 failing accounts, and the three hours of the spray are on top. `Typical` came from your own data, so the query keeps working when the company doubles in size.

But where do you draw the line? "At least twice the typical hour" flags 67 hours. "Four times" works here, but it's a guess. You need to know how much an ordinary hour moves around.

### Step 2: Measure how much normal varies

The usual move is average plus three standard deviations. The trouble is that the attack is part of the data you're measuring. A big spike pulls the average up and stretches the standard deviation, so it helps to hide itself.

This matters most when you look back over a short period. Take only the 17 hours from noon on 16 November to 05:00 on 17 November, and score its busiest hour both ways:

| Method | Typical | Spread | Score for 354 accounts | Flagged? |
| --- | ---: | ---: | ---: | --- |
| Average and standard deviation | 150 | 91 | 2.3 | No, it's under 3 |
| Median and median absolute deviation | 128 | 39 | 3.9 | Yes, it's over 3.5 |

The **median absolute deviation** (MAD) is simpler than it sounds. Work out how far each hour is from the median, then take the median of those distances. A few wild hours can't move it much.

You need the median first, and then a second number that depends on it. This is where `toscalar()` shines, because one can feed the next:

```SQL
let Hourly = materialize(
    SigninLogs
    | where ResultType in ("50126", "50053")
    | summarize Users = dcount(UserPrincipalName) by Hour = bin(TimeGenerated, 1h));
let Typical = toscalar(Hourly | summarize percentile(Users, 50));
let Spread = toscalar(Hourly | summarize percentile(abs(Users - Typical), 50));
Hourly
| extend Score = round(0.6745 * (Users - Typical) / Spread, 1)
| where Score > 3.5
| order by Hour asc
```

| Hour | Users | Score |
| --- | ---: | ---: |
| 17 Nov 02:00 | 288 | 4.0 |
| 17 Nov 03:00 | 354 | 5.2 |
| 17 Nov 04:00 | 339 | 5.0 |

Three hours out of 720, and all three are the attack. The next highest hour scores 2.3.

The `0.6745` puts the score on the same scale as standard deviations for data that follows a bell curve, and 3.5 is a common cutoff for this score.

`Hourly` is used three times, so it's wrapped in `materialize()`. That matters for more than speed. `dcount()` is an estimate, and materializing means that all three uses see the same estimate.

### Step 3: Find out what's different about those hours

"Something is wrong at 03:00" isn't much of an alert. Use `toscalar()` again, this time to carry the flagged hours into the next step as a list:

```SQL
let Failures = materialize(
    SigninLogs
    | where ResultType in ("50126", "50053")
    | project TimeGenerated, UserPrincipalName, IPAddress, ClientAppUsed, UserAgent);
let Hourly = materialize(Failures | summarize Users = dcount(UserPrincipalName) by Hour = bin(TimeGenerated, 1h));
let Typical = toscalar(Hourly | summarize percentile(Users, 50));
let Spread = toscalar(Hourly | summarize percentile(abs(Users - Typical), 50));
let FlaggedHours = toscalar(Hourly | where 0.6745 * (Users - Typical) / Spread > 3.5 | summarize make_list(Hour));
let InFlagged = materialize(Failures | where bin(TimeGenerated, 1h) in (FlaggedHours));
let AllInFlagged = toscalar(InFlagged | count);
InFlagged
| summarize Attempts = count(), Users = dcount(UserPrincipalName), IPs = dcount(IPAddress) by ClientAppUsed, UserAgent
| extend PercentOfFailures = round(100.0 * Attempts / AllInFlagged, 1)
| top 3 by Attempts
```

| ClientAppUsed | UserAgent | Attempts | Users | IPs | PercentOfFailures |
| --- | --- | ---: | ---: | ---: | ---: |
| Authenticated SMTP | BAV2ROPC | 849 | 640 | 40 | 77.1 |
| Browser | Mozilla/5.0 ... Chrome/138 ... | 37 | 25 | 12 | 3.4 |
| Authenticated SMTP | ScanToMail/4.2 | 36 | 1 | 1 | 3.3 |

There it is. One client made 77.1% of the failures: 640 accounts from 40 addresses in three hours, over a sign-in method that skips the browser. `BAV2ROPC` is a user agent that shows up when a client sends a username and password straight to Microsoft Entra ID.

`toscalar()` did three different jobs in that query: a baseline, a list for the filter, and a total for the percentage.

### Step 4: Did it work?

The only question your incident lead cares about:

```SQL
SigninLogs
| where TimeGenerated between (datetime(2026-11-17 02:00) .. datetime(2026-11-17 06:00))
| where UserAgent == "BAV2ROPC" and ResultType !in ("50126", "50053")
| project TimeGenerated, UserPrincipalName, IPAddress, Location, ResultType, ResultDescription
```

| TimeGenerated | UserPrincipalName | IPAddress | Location | ResultType | ResultDescription |
| --- | --- | --- | --- | --- | --- |
| 17 Nov 05:04 | rosa.larson@contoso.com | 198.19.203.201 | BR | 50074 | Strong authentication is required |

One attempt out of 900 failed for a different reason. `50074` means the password was **right** and multifactor authentication stopped the sign-in. The attacker has Rosa's password, and you'll meet them again in [module 6](/courses/advanced-kql/06-seasonality-and-anomalies/).

{{< alert "lightbulb" >}}
That attempt was at 05:04, just after the last flagged hour. The spray was winding down, so 05:00 didn't stand out. Always look a little past the edges of what your query flags.
{{< /alert >}}

## Tune it

- **Quiet companies.** If the median is 0 or 1, `Spread` can be 0 and the score breaks. Use a longer bin such as `4h`, or replace `Spread` with `max_of(Spread, 1)`, which returns the larger of the two.
- **Known noise.** A broken service account that fails all day is already part of your normal, so it won't trigger this. It does make your baseline higher. The exercise deals with one.
- **Tiny spikes.** Add a minimum such as `Users >= 50`, so a move from 2 to 9 doesn't wake anyone up.
- **Smaller sprays.** This baseline is one number for day and night, and the score only passes 3.5 at 259 failing accounts in an hour. At 03:00 on a weekday the usual number is 65, so a night spray has to add almost 200 accounts before anyone notices. When we kept 60% of the accounts in this spray, nothing was flagged. Use the weekly rhythm from [module 6](/courses/advanced-kql/06-seasonality-and-anomalies/) on the same hourly count to catch smaller ones.
- **Slow sprays.** A spray spread over a week may never lift a single hour. Use `bin(TimeGenerated, 1d)` as a second version.

## Take it to production

Advanced hunting has two places to find sign-ins. `SigninLogs` is there if you've connected a Microsoft Sentinel workspace. `EntraIdSignInEvents` needs a Microsoft Entra ID P2 license and uses different column names: `Timestamp`, `AccountUpn`, and `ErrorCode`, which is a number.

Don't expect the same counts from both. `SigninLogs` holds interactive sign-ins, where a person provides a password or another factor. `EntraIdSignInEvents` also holds non-interactive ones, which an app makes on someone's behalf. In Microsoft Sentinel those are in a separate table, `AADNonInteractiveUserSignInLogs`. Each table needs its own baseline.

```SQL
let Failures = materialize(
    EntraIdSignInEvents
    | where Timestamp > ago(30d)
    | where ErrorCode in (50126, 50053)
    | project Timestamp, ReportId, AccountUpn, IPAddress, ClientAppUsed, UserAgent);
let Hourly = materialize(Failures | summarize Users = dcount(AccountUpn) by Hour = bin(Timestamp, 1h));
let Typical = toscalar(Hourly | summarize percentile(Users, 50));
let Spread = toscalar(Hourly | summarize percentile(abs(Users - Typical), 50));
let FlaggedHours = toscalar(
    Hourly
    | where Hour >= bin(ago(1d), 1h) and Users >= 50
    | where 0.6745 * (Users - Typical) / max_of(Spread, 1) > 3.5
    | summarize make_list(Hour));
Failures
| where bin(Timestamp, 1h) in (FlaggedHours)
| summarize arg_max(Timestamp, ReportId, AccountUpn), Attempts = count(), Users = dcount(AccountUpn), IPs = dcount(IPAddress) by ClientAppUsed, UserAgent
| where Users >= 30
```

What changed from the lab version:

- `ago()` replaces the fixed dates, and only hours from the last day can alert. The other 29 days are there for the baseline. `bin(ago(1d), 1h)` starts at a full hour, because the previous run only saw part of that one.
- `arg_max(Timestamp, ReportId, AccountUpn)` finds the row with the latest `Timestamp` and returns the other two columns from that same row. Microsoft recommends that a custom detection returns `Timestamp` and `ReportId` from the same event.
- `AccountUpn` lets the rule wizard fill in an impacted asset. It's one example out of `Users` accounts, so don't reset one password and go home.
- It has minimums, so that small numbers stay quiet.

**Schedule it every 24 hours.** For Defender data, a custom detection looks back 30 days only when it runs daily. An hourly rule looks back four hours, which is far too short for this baseline.

**Leave some overlap.** Microsoft says that a run can start a little late, and logs can arrive late too. The service takes late arrival into account when it picks the events for a run, but this query also filters on the time of the event. If a sign-in arrives after today's run and is more than a day old at the next one, `ago(1d)` leaves it out both times. If a missed event is worse for you than a repeat, use `ago(2d)` in `FlaggedHours`. When a rule runs twice on an event with the same entities, custom details and dynamic details, Defender creates one alert for both.

## Your turn

In step 3 you saw a client called `ScanToMail/4.2` that kept failing for one account.

1. Which account is it, and what percentage of **all** failed sign-ins this month did it cause? Use `toscalar()` for the total.
2. Is it an attack? What would you check to decide?

<details>
<summary>Show the answer</summary>

```SQL
let AllFailures = toscalar(SigninLogs | where ResultType in ("50126", "50053") | count);
SigninLogs
| where ResultType in ("50126", "50053")
| summarize Failures = count(), IPs = dcount(IPAddress), First = min(TimeGenerated), Last = max(TimeGenerated) by UserPrincipalName
| extend PercentOfAll = round(100.0 * Failures / AllFailures, 1)
| top 3 by Failures
```

It's `svc-legacyscan@contoso.com`, with 8,640 failures. That's 13.7% of the whole company's failed sign-ins. The next account has 300.

It isn't an attack. It fails from one address, which is the Denver office, and 8,640 failures over 30 days is one every five minutes, day and night. That's a scanner with an old password saved in it. A spray goes the other way: many accounts and only a few tries for each.

It's still worth fixing. It hides real failures, and somebody left a password in a printer.

</details>

## Read more

- [toscalar()](https://learn.microsoft.com/kusto/query/toscalar-function) and [materialize()](https://learn.microsoft.com/kusto/query/materialize-function) on Microsoft Learn
- [Microsoft Entra error codes](https://learn.microsoft.com/entra/identity-platform/reference-error-codes) and the [sign-in tables in Microsoft Sentinel](https://learn.microsoft.com/azure/sentinel/connect-azure-active-directory)
- [Create custom detection rules](https://learn.microsoft.com/defender-xdr/custom-detection-rules), including how far back each schedule looks

---

This page and its files are on [GitHub](https://github.com/AttacktheSOC/advanced-kql-for-security/tree/main/lessons/01-toscalar-and-materialize).
