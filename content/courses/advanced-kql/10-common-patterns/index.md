+++
title = "Module 10: Find what the attack has in common with autocluster, basket and diffpatterns"
description = "Let autocluster and diffpatterns tell you what a pile of failed sign-ins has in common."
weight = 100
tags = ["KQL", "Advanced KQL"]
authors = ["Dylan Tenebruso"]
showTableOfContents = true
showDate = false
invertPagination = true
summary = "Let autocluster and diffpatterns tell you what a pile of failed sign-ins has in common."
draft = false
+++

- **You'll find:** the fingerprint of a password spray, and the one attempt that worked.
- **Functions:** `autocluster`, `basket`, `diffpatterns`
- **Table:** `SigninLogs`
- **Before you start:** [set up your lab](/courses/advanced-kql/setup/). [Module 1](/courses/advanced-kql/01-toscalar-and-materialize/) finds the hours this module starts from.

## The situation

An alert says that something was wrong with sign-ins on 17 November, between 02:00 and 05:15 UTC. There were 1,241 failed sign-ins. Your job is to work out which ones are the attack, so somebody can block it. (That counts every result code except 0. A few of those are normal parts of signing in, so the production rule is stricter.)

You do what everyone does. You group by one column, look, and then group by the next one:

```SQL
SigninLogs
| where TimeGenerated between (datetime(2026-11-17 02:00) .. datetime(2026-11-17 05:15)) and ResultType != "0"
| summarize Failures = count() by IPAddress
| top 5 by Failures
```

| IPAddress | Failures |
| --- | ---: |
| 203.0.113.30 | 158 |
| 203.0.113.10 | 75 |
| 198.19.201.66 | 32 |
| 198.19.200.36 | 31 |
| 198.19.203.176 | 31 |

The top two are your own offices in Singapore and Denver. So you try country:

| Location | Failures |
| --- | ---: |
| NL | 229 |
| BR | 229 |
| SG | 224 |
| RO | 223 |
| VN | 219 |

Five countries with almost the same number, and one of them is Singapore, where people are at work. Then you try the app, and then the client. With ten columns there are 45 pairs to try, and an attack is often only visible in a combination.

Three **plugins** search the combinations for you. A plugin is an add-on to KQL that you call with `evaluate`, as in `| evaluate autocluster()`.

## When to use it

| Reach for | When | Security example |
| --- | --- | --- |
| `autocluster` | You have a pile of events and want a short summary of what's in it | "What are these 1,241 failures?" |
| `diffpatterns` | You have a bad pile and a normal pile, and want the difference | This night against the other nights, blocked mail against delivered mail |
| `basket` | You want all the combinations above a certain size, also the overlapping ones | Building a list of exclusions, or splitting an attack into its parts |

### When not to use it

- **You already know the column.** `summarize count() by UserAgent` finds this spray in one line, if you happen to think of `UserAgent`.
- **You're looking for one rare event.** These plugins find what's common. `basket` can't go below 1.5% of the rows. For rare things, use [module 4](/courses/advanced-kql/04-rare-and-first-seen/).
- **The columns are nearly unique.** IDs, timestamps and full command lines rarely repeat, so there's no pattern to find in them.
- **You need an alert with a fixed threshold.** The patterns you get back can change from day to day. Use the plugins to investigate, and then write a normal rule from what you learned.

## How it works

A **pattern** is a set of rows that have the same value in one or more columns. "Client is Authenticated SMTP, and user agent is BAV2ROPC" is a pattern. An empty column in the result means "could be anything".

"It failed" covers every row and tells you nothing. A pattern that describes one row in full is no better. `autocluster` looks for the patterns in between and gives you a few. It's a **heuristic**: it starts from a set of points in the data and searches from there, so it finds good patterns without checking every combination. `basket` gives you the patterns above a size limit, with up to five columns in a pattern by default. That can be a long list.

Neither of them knows what's normal. `diffpatterns` does, because you show it. It takes two sets of rows and gives you the patterns whose share of the rows changed the most. Here is why you need that comparison:

{{< chart >}}
type: 'bar',
data: {"labels": ["Sun 1 Nov", "Mon 2 Nov", "Tue 3 Nov", "Wed 4 Nov", "Thu 5 Nov", "Fri 6 Nov", "Sat 7 Nov", "Sun 8 Nov", "Mon 9 Nov", "Tue 10 Nov", "Wed 11 Nov", "Thu 12 Nov", "Fri 13 Nov", "Sat 14 Nov", "Sun 15 Nov", "Mon 16 Nov", "Tue 17 Nov", "Wed 18 Nov", "Thu 19 Nov", "Fri 20 Nov", "Sat 21 Nov", "Sun 22 Nov", "Mon 23 Nov", "Tue 24 Nov", "Wed 25 Nov", "Thu 26 Nov", "Fri 27 Nov", "Sat 28 Nov", "Sun 29 Nov", "Mon 30 Nov"], "datasets": [{"label": "All failed sign-ins", "data": [63, 263, 339, 378, 336, 343, 145, 73, 264, 351, 350, 350, 341, 139, 70, 307, null, 354, 348, 350, 117, 84, 284, 351, 343, 358, 292, 93, 76, 289], "backgroundColor": "#257de0", "borderWidth": 0, "grouped": false, "barPercentage": 0.9, "categoryPercentage": 1, "order": 2}, {"label": "Night of the spray", "data": [null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, 1241, null, null, null, null, null, null, null, null, null, null, null, null, null], "backgroundColor": "#f47230", "borderWidth": 0, "grouped": false, "barPercentage": 0.9, "categoryPercentage": 1, "order": 2}, {"type": "line", "label": "The scanner, 39 every night", "data": [39, 39, 39, 39, 39, 39, 39, 39, 39, 39, 39, 39, 39, 39, 39, 39, 39, 39, 39, 39, 39, 39, 39, 39, 39, 39, 39, 39, 39, 39], "borderColor": "#8a8a8a", "backgroundColor": "#8a8a8a", "borderWidth": 2, "pointRadius": 0, "order": 1}]},
options: {
  animation: false,
  interaction: { mode: 'index', intersect: false },
  plugins: { title: { display: true, color: document.documentElement.classList.contains('dark') ? '#d4d4d4' : '#525252', text: "Failed sign-ins between 02:00 and 05:15 UTC, per night" }, legend: { labels: { color: document.documentElement.classList.contains('dark') ? '#d4d4d4' : '#525252' } }, tooltip: { filter: (item) => item.raw !== null } },
  scales: {
    x: { grid: { display: false }, ticks: { color: document.documentElement.classList.contains('dark') ? '#d4d4d4' : '#525252', autoSkip: false, maxRotation: 0, callback: (value) => ({"0": "1 Nov", "3": "4 Nov", "6": "7 Nov", "9": "10 Nov", "12": "13 Nov", "15": "16 Nov", "18": "19 Nov", "21": "22 Nov", "24": "25 Nov", "27": "28 Nov"})[value] ?? null } },
    y: { grid: { color: document.documentElement.classList.contains('dark') ? '#404040' : '#e5e5e5' }, ticks: { color: document.documentElement.classList.contains('dark') ? '#d4d4d4' : '#525252' }, beginAtZero: true, max: 1250 }
  }
}
{{< /chart >}}

<p class="text-sm text-neutral">Failed sign-ins between 02:00 and 05:15 UTC on each night of November. The other nights have between 63 and 378. The night of 17 November has 1,241. A scanner causes 39 of them every single night.</p>

The gray line is a scanner with an old password. It fails 39 times every night, always in the same way, so it's a perfect pattern. It's also not news, and only a comparison with other nights can tell you that.

## Build it step by step

### Step 1: Choose the columns

This is the step that decides whether you get anything useful. Keep the columns that describe **how** something was done: client, user agent, app, country, operating system. Drop:

- **IDs and timestamps**, because every row is different.
- **IP addresses and users**, at first. The attacker spread the attempts over 40 addresses and 640 accounts, precisely so that these don't stand out.
- **Descriptions that repeat another column.** `ResultDescription` says the same as `ResultType` and adds nothing.

Try the wrong columns to see what happens:

```SQL
SigninLogs
| where TimeGenerated between (datetime(2026-11-17 02:00) .. datetime(2026-11-17 05:15)) and ResultType != "0"
| project IPAddress, UserPrincipalName, CorrelationId
| evaluate autocluster()
```

| SegmentId | Count | Percent | IPAddress | UserPrincipalName | CorrelationId |
| ---: | ---: | ---: | --- | --- | --- |
| 0 | 158 | 12.7 | 203.0.113.30 | | |
| 1 | 75 | 6.0 | 203.0.113.10 | | |

Your own offices again.

### Step 2: Ask for the pattern

```SQL
SigninLogs
| where TimeGenerated between (datetime(2026-11-17 02:00) .. datetime(2026-11-17 05:15)) and ResultType != "0"
| project ClientAppUsed, UserAgent, AppDisplayName, Location, ResultType
| evaluate autocluster()
```

| SegmentId | Count | Percent | ClientAppUsed | UserAgent | AppDisplayName | Location | ResultType |
| ---: | ---: | ---: | --- | --- | --- | --- | --- |
| 0 | 899 | 72.4 | Authenticated SMTP | BAV2ROPC | Office 365 Exchange Online | | 50126 |

One row. `autocluster` searched the combinations and said: 72.4% of these failures are the same thing. The empty `Location` tells you something too. The country varies, so blocking one won't help.

### Step 3: Look for the pattern without the result

Did you notice the last column? `50126` means a wrong password. The pattern has 899 rows, but the spray had 900 attempts. **The attempt that's missing is the one that got the password right.**

The result code is what happened, and the other columns are how it was done. When you scope an attack, take the outcome out of the fingerprint, and then ask what the outcomes were. Widen the window as well. This query takes the whole day, because an attack doesn't have to start and stop where your alert did:

```SQL
SigninLogs
| where TimeGenerated between (datetime(2026-11-17) .. datetime(2026-11-18))
| where ClientAppUsed == "Authenticated SMTP" and UserAgent == "BAV2ROPC" and AppDisplayName == "Office 365 Exchange Online"
| summarize Attempts = count(), Users = dcount(UserPrincipalName), IPs = dcount(IPAddress), Countries = make_set(Location), First = min(TimeGenerated), Last = max(TimeGenerated), Example = take_any(UserPrincipalName) by ResultType, ResultDescription
```

| ResultType | ResultDescription | Attempts | Users | IPs | Countries | First | Last | Example |
| --- | --- | ---: | ---: | ---: | --- | --- | --- | --- |
| 50126 | Invalid username or password | 899 | 640 | 40 | BR, RO, NL, VN | 02:10:18 | 05:10:07 | hugo.vargas@contoso.com |
| 50074 | Strong authentication is required | 1 | 1 | 1 | BR | 05:04:13 | 05:04:13 | rosa.larson@contoso.com |

The second row is Rosa. `50074` means that the password was correct and multifactor authentication stopped the sign-in. Copying the pattern straight from step 2 into your `where` would have hidden the only account that needs a new password today. The wider window found nothing more: the spray ran from 02:10 to 05:10.

### Step 4: Compare with normal nights

`autocluster` got lucky here, because the attack was most of the pile. Now give `diffpatterns` something to compare with: the same hours on the other 29 nights.

```SQL
SigninLogs
| where ResultType != "0"
| where TimeGenerated - startofday(TimeGenerated) between (2h .. 5h + 15m)
| extend Night = iff(startofday(TimeGenerated) == datetime(2026-11-17), "Spray night", "Other nights")
| project Night, ClientAppUsed, UserAgent, AppDisplayName, Location
| evaluate diffpatterns(Night, "Spray night", "Other nights", "~", 0.2)
```

| CountA | CountB | PercentA | PercentB | PercentDiffAB | ClientAppUsed | UserAgent | AppDisplayName | Location |
| ---: | ---: | ---: | ---: | ---: | --- | --- | --- | --- |
| 900 | 0 | 72.5 | 0.0 | 72.5 | Authenticated SMTP | BAV2ROPC | Office 365 Exchange Online | |
| 224 | 4,773 | 18.1 | 64.1 | 46.0 | | | | SG |
| 182 | 3,762 | 14.7 | 50.5 | 35.8 | Browser | | | |
| 120 | 2,558 | 9.7 | 34.3 | 24.7 | Mobile Apps and Desktop clients | | | |
| 95 | 2,328 | 7.7 | 31.2 | 23.6 | | | | US |

The arguments are the column that splits the rows, the value for set A, the value for set B, an optional weight column, and the smallest difference to report. `"~"` means "use the default", and `0.2` means that a pattern's share has to change by at least 20 percentage points. The default is 5 points, and gives you a longer list.

**Look at `CountB` in the first row.** This combination was 900 of the failures that night, and none of the 7,451 failures on the other nights. The scanner isn't in the list either. It fails the same 39 times every night, but its share drops from 15% to 3% because the pile grew. That 12-point change is below the limit of 20 points in this query.

{{< alert "lightbulb" >}}
The other rows are not findings. Singapore went from 64% of the failures to 18%, but nothing happened there. It had 224 failures that night, and between 203 and 250 on every other weekday night. When 900 extra rows join the pile, everyone else's **share** shrinks. Always check the counts.
{{< /alert >}}

What if the attack is smaller? We kept only one in 20 of the attempts and ran both again. `autocluster` returned three patterns: browsers in Singapore, mobile and desktop apps in Singapore, and the scanner. No spray. `diffpatterns` still had the spray in first place.

### Step 5: Split it with basket

`basket` has a size limit of 5% by default. That still gives you a lot of rows, so filter them:

```SQL
SigninLogs
| where TimeGenerated between (datetime(2026-11-17 02:00) .. datetime(2026-11-17 05:15)) and ResultType != "0"
| project ClientAppUsed, UserAgent, AppDisplayName, Location
| evaluate basket()
| where UserAgent == "BAV2ROPC" and isnotempty(Location)
| project Count, Percent = round(Percent, 1), UserAgent, Location
| order by Count desc
```

| Count | Percent | UserAgent | Location |
| ---: | ---: | --- | --- |
| 229 | 18.5 | BAV2ROPC | NL |
| 229 | 18.5 | BAV2ROPC | BR |
| 223 | 18.0 | BAV2ROPC | RO |
| 219 | 17.6 | BAV2ROPC | VN |

Four countries, with about a quarter of the attempts each. That looks like one attacker with a proxy list, and not like four attackers.

### Step 6: Turn it into a rule

The fingerprint is good for blocking today's attacker. `BAV2ROPC` on its own isn't a good rule, because the next one will use something else. So ask what made this fingerprint suspicious: **it failed almost every time, and for a lot of different people.** Look for any client that does that:

```SQL
SigninLogs
| summarize Attempts = count(), Failed = countif(ResultType != "0"), FailedUsers = dcountif(UserPrincipalName, ResultType != "0"), IPs = dcount(IPAddress) by Day = bin(TimeGenerated, 1d), ClientAppUsed, UserAgent
| extend FailedPercent = round(100.0 * Failed / Attempts, 1)
| where FailedUsers >= 30 and FailedPercent >= 80
```

| Day | ClientAppUsed | UserAgent | Attempts | Failed | FailedUsers | IPs | FailedPercent |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: |
| 17 Nov | Authenticated SMTP | BAV2ROPC | 900 | 900 | 640 | 40 | 100 |

One row in 30 days, and it's the attack. The scanner fails 100% of the time too, but only for one account. The browsers fail for hundreds of people, but people get in most of the time.

## Tune it

- **`SizeWeight` in `autocluster`.** The default is 0.5. Closer to 1 gives you fewer and broader patterns, and closer to 0 gives you more specific ones. With `0.9` the pattern above grows to 938 rows, because it drops the user agent and swallows the scanner.
- **`Threshold` in `diffpatterns` and `basket`.** Both start at 0.05, and the lowest value is 0.015. Lower it when you expect the attack to be a small part of the rows.
- **Comparing the right things.** Compare a night with other nights. Against the whole month, "it was night" becomes your finding.
- **Lots of rows.** Count first, and hand the plugin the counts as weights: `summarize N = count() by ClientAppUsed, UserAgent, AppDisplayName, Location`, and then `evaluate autocluster("~", N)`. For `diffpatterns`, the weight goes right after the two values.
- **Small changes between runs.** `basket` uses sampling to choose its first values, so patterns close to the limit may come and go.
- **User agents with version numbers.** Chrome 138 and Chrome 139 count as two different values, which splits normal traffic into small pieces. Cut the version out with `replace_regex()` if that gets in your way.

## Take it to production

{{< alert "lightbulb" >}}
The pages for `autocluster`, `basket` and `diffpatterns` list Azure Data Explorer and Fabric under "Applies to", and leave out Azure Monitor and Microsoft Sentinel. Other Microsoft pages disagree: the Azure Monitor tutorial on machine learning runs `diffpatterns` in Log Analytics, and Microsoft's [KQL guide for Sentinel](https://learn.microsoft.com/kusto/query/tutorials/common-tasks-microsoft-sentinel) names `autocluster` and `diffpatterns` as available plugins. We haven't run them in advanced hunting. If a plugin isn't available there, use the version without one below.
{{< /alert >}}

**For an investigation, with the plugin.** Put in the start and length of the strange period:

```SQL
let Start = ago(1d);
let Length = 4h;
EntraIdSignInEvents
| where Timestamp > ago(30d) and ErrorCode != 0
| where (Timestamp - (Start - 30d)) % 1d between (0h .. Length)
| extend Period = iff(Timestamp >= Start, "Strange", "Normal")
| project Period, ClientAppUsed, UserAgent, Application, Country
| evaluate diffpatterns(Period, "Strange", "Normal", "~", 0.1)
```

The line with `% 1d` keeps the same hours of every day. It takes the time since a starting point 30 days before `Start`, and `%` gives what's left after you take out the whole days. Between `0h` and `Length` means "within the first four hours after that time of day".

<details>
<summary>The same idea without a plugin</summary>

This compares one value at a time, so you have to put the combination together yourself. `pack_array()` puts the four values of a row in a list, and `mv-expand` gives each of them its own row:

```SQL
let Start = ago(1d);
let Length = 4h;
let Failures = materialize(
    EntraIdSignInEvents
    | where Timestamp > ago(30d) and ErrorCode != 0
    | where (Timestamp - (Start - 30d)) % 1d between (0h .. Length)
    | project Strange = Timestamp >= Start, ClientAppUsed, UserAgent, Application, Country);
let StrangeRows = toscalar(Failures | summarize countif(Strange));
let NormalRows = toscalar(Failures | summarize countif(not(Strange)));
Failures
| mv-expand Value = pack_array(strcat("Client: ", ClientAppUsed), strcat("User agent: ", UserAgent), strcat("App: ", Application), strcat("Country: ", Country)) to typeof(string)
| summarize StrangeCount = countif(Strange), NormalCount = countif(not(Strange)) by Value
| extend StrangePercent = round(100.0 * StrangeCount / StrangeRows, 1), NormalPercent = round(100.0 * NormalCount / NormalRows, 1)
| extend Difference = round(StrangePercent - NormalPercent, 1)
| where Difference >= 10
| order by Difference desc
```

We ran it on the lab with the start set to 17 November at 02:00, so the normal side is the 16 nights before it:

| Value | StrangeCount | NormalCount | StrangePercent | NormalPercent | Difference |
| --- | ---: | ---: | ---: | ---: | ---: |
| User agent: BAV2ROPC | 900 | 0 | 68.6 | 0.0 | 68.6 |
| Client: Authenticated SMTP | 948 | 768 | 72.3 | 15.4 | 56.9 |
| App: Office 365 Exchange Online | 999 | 1,363 | 76.1 | 27.4 | 48.7 |
| Country: BR | 229 | 0 | 17.5 | 0.0 | 17.5 |
| Country: NL | 229 | 0 | 17.5 | 0.0 | 17.5 |
| Country: RO | 223 | 0 | 17.0 | 0.0 | 17.0 |
| Country: VN | 219 | 0 | 16.7 | 0.0 | 16.7 |

</details>

**For a detection,** use the rule from step 6. It needs no plugin:

```SQL
let PasswordFailures = dynamic([50126, 50053, 50055, 50057]);
EntraIdSignInEvents
| where Timestamp > ago(1d)
| summarize arg_max(Timestamp, ReportId, AccountUpn), Attempts = count(), Failed = countif(ErrorCode in (PasswordFailures)), FailedUsers = dcountif(AccountUpn, ErrorCode in (PasswordFailures)), StoppedByMfa = make_set_if(AccountUpn, ErrorCode in (50074, 50076), 20), IPs = dcount(IPAddress), Countries = make_set(Country, 20) by ClientAppUsed, UserAgent
| extend FailedPercent = round(100.0 * Failed / Attempts, 1)
| where FailedUsers >= 30 and FailedPercent >= 80
```

What changed from the lab version:

- **It counts four error codes, and not everything above 0.** They stand for a wrong password (`50126`), an account that's locked or an address that's blocked (`50053`), an expired password (`50055`) and a disabled account (`50057`). Other codes are part of a normal sign-in. Microsoft calls `50140` "an expected part of the sign in flow", and `50058` is common when somebody hasn't signed in yet. An app that returns those for 30 people would look like a spray.
- **`StoppedByMfa` lists the accounts to look at first.** `50074` and `50076` mean that multifactor authentication was required. In a spray, that's where the password was probably right. On the lab, the spray has 899 failures out of 900, and Rosa is the one name in this column.
- **It returns an example account.** `arg_max` takes `Timestamp`, `ReportId` and `AccountUpn` from the latest attempt. The list of targeted accounts comes from the query in step 3.

Before you turn it on:

- **Schedule it every 24 hours** ([why, and how to overlap the runs](/courses/advanced-kql/01-toscalar-and-materialize/#take-it-to-production)). It has no baseline, so it can also run every 3 hours with `ago(12h)`, or hourly with `ago(4h)`. Lower the number of users when you shorten the window.
- **What it misses.** An attacker who copies the user agent of your most common browser drowns in everyone else's successful sign-ins. Module 1's rule doesn't care about the client, so run both.
- **Expect broken apps.** An app that fails for everyone looks exactly like this.
- **Which table?** `EntraIdSignInEvents` needs a Microsoft Entra ID P2 license. You can use `SigninLogs` from Microsoft Sentinel instead, but it only has interactive sign-ins, so [the counts will differ](/courses/advanced-kql/01-toscalar-and-materialize/#take-it-to-production).

## Your turn

Apart from the spray, the busiest hour for wrong passwords in November was Friday 13 November at 16:00 UTC, with 229 failures from 188 accounts. Is that a second spray?

1. Use `diffpatterns` to compare that hour with 16:00 on the other weekdays. Look only at wrong passwords, `50126`.
2. What do you tell your team?

<details>
<summary>Show the answer</summary>

```SQL
SigninLogs
| where ResultType == "50126" and hourofday(TimeGenerated) == 16 and dayofweek(TimeGenerated) between (1d .. 5d)
| extend Hour = iff(startofday(TimeGenerated) == datetime(2026-11-13), "Friday 13", "Other weekdays")
| project Hour, ClientAppUsed, UserAgent, AppDisplayName, Location
| evaluate diffpatterns(Hour, "Friday 13", "Other weekdays")
```

| CountA | CountB | PercentA | PercentB | PercentDiffAB | ClientAppUsed |
| ---: | ---: | ---: | ---: | ---: | --- |
| 146 | 2,156 | 63.8 | 56.5 | 7.2 | Browser |
| 71 | 1,417 | 31.0 | 37.2 | 6.2 | Mobile Apps and Desktop clients |

Slightly more browsers and slightly fewer apps, and nothing else reached 5 points. In the spray, one pattern went from 0% to 72%.

Then check whether the failures grew faster than the sign-ins:

```SQL
SigninLogs
| where hourofday(TimeGenerated) == 16 and dayofweek(TimeGenerated) between (1d .. 5d)
| summarize SignIns = count(), WrongPassword = countif(ResultType == "50126") by Day = startofday(TimeGenerated)
| extend Percent = round(100.0 * WrongPassword / SignIns, 1)
| top 3 by WrongPassword
```

| Day | SignIns | WrongPassword | Percent |
| --- | ---: | ---: | ---: |
| 13 Nov | 5,477 | 229 | 4.2 |
| 11 Nov | 5,582 | 226 | 4.0 |
| 25 Nov | 5,599 | 224 | 4.0 |

It's a normal busy hour with the same mix of clients and about the same failure rate. (The average for 16:00 on weekdays is 3.7%.) You can close it, and you can say why. "Nothing is different" is a real result.

</details>

## Read more

- [autocluster](https://learn.microsoft.com/kusto/query/autocluster-plugin), [basket](https://learn.microsoft.com/kusto/query/basket-plugin) and [diffpatterns](https://learn.microsoft.com/kusto/query/diffpatterns-plugin) on Microsoft Learn
- [Anomaly diagnosis for root cause analysis](https://learn.microsoft.com/kusto/query/anomaly-diagnosis), where Microsoft uses all three on one incident
- [Machine learning in Azure Monitor with KQL](https://learn.microsoft.com/azure/azure-monitor/logs/kql-machine-learning-azure-monitor), with `diffpatterns` in Log Analytics

---

This page and its files are on [GitHub](https://github.com/AttacktheSOC/advanced-kql-for-security/tree/main/lessons/10-common-patterns).
