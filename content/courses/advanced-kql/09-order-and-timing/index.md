+++
title = "Module 9: Get the story in the right order with scan"
description = "Follow events in order with scan: denied, denied, denied, approved, inbox rule."
weight = 90
tags = ["KQL", "Advanced KQL"]
authors = ["Dylan Tenebruso"]
showTableOfContents = true
showDate = false
invertPagination = true
summary = "Follow events in order with scan: denied, denied, denied, approved, inbox rule."
draft = false
+++

- **You'll find:** an attacker who sends 14 sign-in prompts, gets one approved, and hides mail 16 minutes later.
- **Functions:** `scan`, `partition`, `prev()`
- **Tables:** `SigninLogs`, `AuditLogs`, `CloudAppEvents`
- **Before you start:** [set up your lab](/courses/advanced-kql/setup/). [Module 1](/courses/advanced-kql/01-toscalar-and-materialize/) explains how the attacker got Rosa's password.

## The situation

The attacker has a password, and multifactor authentication is in the way. So they sign in again and again, and the victim's phone buzzes again and again, until somebody taps Approve to make it stop. This is called MFA fatigue.

The rule most of us would write counts the failures. `500121` means the multifactor step failed:

```SQL
SigninLogs
| where ResultType == "500121"
| summarize Denied = count() by UserPrincipalName, Hour = bin(TimeGenerated, 1h)
| where Denied >= 5
```

| UserPrincipalName | Hour | Denied |
| --- | --- | ---: |
| rosa.larson@contoso.com | 18 Nov 05:00 | 14 |

One row, and it's the attack. It's a good rule to have, with two problems:

- **It can't tell you how the story ended.** Did Rosa ignore 14 prompts, or approve the last one? One of those is a password reset. The other is an incident.
- **It needs a lot of prompts.** A luckier attacker gets approved on the second try. Drop the threshold to 1 and you get 2,983 rows from 923 people.

So look at what happens next. After getting in, attackers often register their own sign-in method and add an inbox rule that hides mail. Let's join the three on the user and ask for all of them within a day:

```SQL
let Denied = SigninLogs
    | where ResultType == "500121"
    | project User = UserPrincipalName, DeniedAt = TimeGenerated;
let Info = AuditLogs
    | where OperationName == "User registered security info"
    | project User = tostring(InitiatedBy.user.userPrincipalName), InfoAt = TimeGenerated;
CloudAppEvents
| where ActionType == "New-InboxRule"
| project User = AccountId, RuleAt = Timestamp
| join kind=inner Denied on User
| join kind=inner Info on User
| where abs(RuleAt - DeniedAt) < 1d and abs(RuleAt - InfoAt) < 1d
| summarize Combinations = count(), People = dcount(User)
```

| Combinations | People |
| ---: | ---: |
| 86 | 18 |

Eighteen people did all three within a day, and 17 of them just had a busy day. The events are the same as the attacker's. **What's different is the order, and how quickly one follows the other.**

## When to use it

| Reach for | When | Security example |
| --- | --- | --- |
| `scan` | Several steps must happen in order, and a step can repeat | Denied, denied, denied, approved, inbox rule |
| `scan` | A row's meaning depends on something you have to remember from earlier rows | A running count that starts again after 10 quiet minutes |
| `partition` | A row-by-row operation has to run separately for each user or device | One timeline per account, so users don't get mixed |
| `prev()` | You only need the row just before this one | A success right after a failure, or the gap between two events |

### When not to use it

- **You have two steps and each happens once.** A `join` with a time condition is easier for the next person to read.
- **You only want to group events that are close together.** `row_window_session()` is made for that. My article on [practical temporal proximity with KQL](https://attackthesoc.com/posts/practical-temporal-proximity-with-kql/) covers it.
- **The order isn't reliable.** If two sources have clocks that disagree, or timestamps rounded to the minute, a strict order will drop real attacks.
- **The attacker can do the steps in any order.** Counting how many different steps you saw in a day is more robust then.

{{< alert "lightbulb" >}}
You may run into `sequence_detect`, a plugin that looks like it does the same thing. Its own page lists Azure Data Explorer and Fabric, and leaves out Microsoft Sentinel, although Microsoft's [KQL guide for Sentinel](https://learn.microsoft.com/kusto/query/tutorials/common-tasks-microsoft-sentinel) names it as an available plugin. The page for `scan` lists all of them.
{{< /alert >}}

## How it works

`scan` reads your rows one at a time, from top to bottom, like a person reading a log. You give it a list of **steps**, and each step has a condition. While it reads, it remembers the last row that matched each step, and later steps can use what it remembers. That memory is called the **state**.

- A row can only match step 2 if step 1 already matched. That's what enforces the order.
- Rows that match nothing are skipped. They don't break the sequence.
- `declare` adds your own columns to the memory, such as a counter.
- `=>` comes after a step's condition and fills those columns. Read `step Denied: Event == "denied" => Prompts = 1` as "when a row is a denied prompt, set `Prompts` to 1".
- A step's name and a dot give you what it remembers. `Denied.Time` is the time of the last denied prompt.
- `output = none` on a step means "remember this, but don't show it to me".

This is what `scan` remembers while it reads Rosa's night:

{{< chart >}}
type: 'bar',
data: {"labels": ["05:00", "05:01", "05:02", "05:03", "05:04", "05:05", "05:06", "05:07", "05:08", "05:09", "05:10", "05:11", "05:12", "05:13", "05:14", "05:15", "05:16", "05:17", "05:18", "05:19", "05:20", "05:21", "05:22", "05:23", "05:24", "05:25", "05:26", "05:27", "05:28", "05:29", "05:30", "05:31", "05:32", "05:33", "05:34", "05:35", "05:36", "05:37", "05:38", "05:39", "05:40"], "datasets": [{"label": "Denied prompt", "data": [0, 0, 0, 1, 2, 0, 3, 4, 5, 0, 6, 7, 0, 8, 9, 10, 11, 0, 12, 13, 0, 14, null, 0, 0, 0, null, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, null, 0, 0], "backgroundColor": "#257de0", "borderWidth": 0, "grouped": false, "barPercentage": 0.9, "categoryPercentage": 1, "order": 2}, {"label": "Approved 05:22, security info 05:26, inbox rule 05:38", "data": [null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, 14, null, null, null, 14, null, null, null, null, null, null, null, null, null, null, null, 14, null, null], "backgroundColor": "#f47230", "borderWidth": 0, "grouped": false, "barPercentage": 0.9, "categoryPercentage": 1, "order": 2}]},
options: {
  animation: false,
  interaction: { mode: 'index', intersect: false },
  plugins: { title: { display: true, color: document.documentElement.classList.contains('dark') ? '#d4d4d4' : '#525252', text: "Denied prompts that scan remembers for Rosa, 18 November (UTC)" }, legend: { labels: { color: document.documentElement.classList.contains('dark') ? '#d4d4d4' : '#525252' } }, tooltip: { filter: (item) => item.raw !== null } },
  scales: {
    x: { grid: { display: false }, ticks: { color: document.documentElement.classList.contains('dark') ? '#d4d4d4' : '#525252', autoSkip: false, maxRotation: 0, callback: (value) => ({"0": "05:00", "5": "05:05", "10": "05:10", "15": "05:15", "20": "05:20", "25": "05:25", "30": "05:30", "35": "05:35", "40": "05:40"})[value] ?? null } },
    y: { grid: { color: document.documentElement.classList.contains('dark') ? '#404040' : '#e5e5e5' }, ticks: { color: document.documentElement.classList.contains('dark') ? '#d4d4d4' : '#525252' }, beginAtZero: true, max: 16 }
  }
}
{{< /chart >}}

<p class="text-sm text-neutral">The number of denied prompts that scan remembers for Rosa on 18 November. It climbs from 1 at 05:03 to 14 at 05:21. The sign-in at 05:22, the new security info at 05:26 and the inbox rule at 05:38 all still carry the 14.</p>

## Build it step by step

### Step 1: Try prev() first

"A denied prompt, then a success" only needs the previous row. Sort by user and time, then look one row back:

```SQL
SigninLogs
| where ResultType in ("500121", "0")
| sort by UserPrincipalName asc, TimeGenerated asc
| where ResultType == "0" and prev(ResultType) == "500121" and prev(UserPrincipalName) == UserPrincipalName and TimeGenerated - prev(TimeGenerated) <= 10m
| summarize Times = count(), People = dcount(UserPrincipalName)
```

| Times | People |
| ---: | ---: |
| 1,739 | 760 |

That's what a slow phone looks like at a company with 1,000 people.

{{< alert "lightbulb" >}}
Keep every condition that uses `prev()` in the same `where`. When we split this one over two lines, the second `where` only saw the rows that were left after the first, so the "previous row" was a different one. The result dropped from 1,739 to 1, with no error.
{{< /alert >}}

But you can't ask `prev()` "how many denials came before this?" when you don't know how many rows to look back.

### Step 2: Count the prompts with scan

```SQL
SigninLogs
| where ResultType in ("500121", "0")
| project Time = TimeGenerated, User = UserPrincipalName, IP = IPAddress, Event = iff(ResultType == "0", "signed in", "denied")
| partition hint.strategy=native by User (
    sort by Time asc
    | scan declare (Prompts: long, FirstPrompt: datetime) with (
        step Denied output=none: Event == "denied"
            => Prompts = iff(isnull(Denied.Prompts) or Time - Denied.Time > 10m, 1, Denied.Prompts + 1),
               FirstPrompt = iff(isnull(Denied.Prompts) or Time - Denied.Time > 10m, Time, Denied.FirstPrompt);
        step Approved: Event == "signed in" and IP == Denied.IP and Time - Denied.Time <= 10m
            => Prompts = Denied.Prompts, FirstPrompt = Denied.FirstPrompt;
    ))
| where Prompts >= 3
| project User, FirstPrompt, ApprovedAt = Time, Prompts, IP
```

| User | FirstPrompt | ApprovedAt | Prompts | IP |
| --- | --- | --- | ---: | --- |
| rosa.larson@contoso.com | 18 Nov 05:03:40 | 18 Nov 05:22:24 | 14 | 198.19.203.77 |

Take it slowly:

- **`partition ... by User`** gives each person their own `scan`. Without it, one person's denied prompt can be followed by a stranger's sign-in. The hint tells Kusto how to split the work. The `native` strategy is the one Microsoft recommends for thousands of values. If you leave the hint out, you get the `legacy` strategy, which gives an error above 64 values.
- **`Denied.Prompts`** is the counter from the last denied row. When there isn't one, it's null, and the count starts at 1.
- **`Time - Denied.Time > 10m`** starts the count again after a quiet spell. See the note below.
- **`IP == Denied.IP`** asks for the same address on both sides. Rosa signed in from their usual address at 05:24, two minutes after the attacker. Without this condition you'd get a second row, and it would be the victim.

{{< alert "lightbulb" >}}
The reset is easy to forget, and the query runs happily without it. Then denials that are weeks apart pile up in one count. When we took it out, the query above returned 169 people instead of one, and Rosa's sequence seemed to start on 7 November.
{{< /alert >}}

### Step 3: Put everything on one timeline

`scan` reads one table. To follow someone across three, give the rows the same columns and use `union`.

To keep it cheap, **start with the rarest step**. That's inbox rules, with 241 from 214 people. Then only load the other events for those people.

```SQL
let Window = 1h;
let Rules = materialize(
    CloudAppEvents
    | where ActionType == "New-InboxRule"
    | project Time = Timestamp, User = AccountId, IP = IPAddress, Event = "inbox rule", Detail = ObjectName);
let People = Rules | distinct User;
let SignIns = SigninLogs
    | where ResultType in ("500121", "0") and UserPrincipalName in (People)
    | project Time = TimeGenerated, User = UserPrincipalName, IP = IPAddress, Event = iff(ResultType == "0", "signed in", "denied"), Detail = AppDisplayName;
let Info = AuditLogs
    | where OperationName == "User registered security info"
    | extend User = tostring(InitiatedBy.user.userPrincipalName)
    | where User in (People)
    | project Time = TimeGenerated, User, IP = tostring(InitiatedBy.user.ipAddress), Event = "security info", Detail = OperationName;
union SignIns, Info, Rules
| partition hint.strategy=native by User (
    sort by Time asc
    | scan declare (Prompts: long, ApprovedAt: datetime) with (
        step Denied output=none: Event == "denied"
            => Prompts = iff(isnull(Denied.Prompts) or Time - Denied.Time > 10m, 1, Denied.Prompts + 1);
        step Approved: Event == "signed in" and IP == Denied.IP and Time - Denied.Time <= 10m
            => Prompts = Denied.Prompts, ApprovedAt = Time;
        step Registered: Event == "security info" and Time - Approved.Time <= Window
            => Prompts = Denied.Prompts, ApprovedAt = Approved.Time;
        step Hidden: Event == "inbox rule" and Time - Approved.Time <= Window
            => Prompts = Denied.Prompts, ApprovedAt = Approved.Time;
    ))
| where User == "rosa.larson@contoso.com" and Time between (datetime(2026-11-18 05:00) .. datetime(2026-11-18 06:00))
| project Time, Event, Prompts, IP, Detail
```

| Time | Event | Prompts | IP | Detail |
| --- | --- | ---: | --- | --- |
| 05:22:24 | signed in | 14 | 198.19.203.77 | Microsoft 365 Portal |
| 05:26:10 | security info | 14 | 198.19.203.77 | User registered security info |
| 05:38:12 | inbox rule | 14 | 198.19.203.77 | Name=.; SubjectContainsWords=invoice,payment,wire; MoveToFolder=RSS Feeds; MarkAsRead=True |

Look at `Hidden`. It checks the time since `Approved`, which is two steps back. Every step can use the memory of all the steps before it.

### Step 4: Only show people who finished

Now drop the filter on Rosa, and only return the last step. Two changes to the query from step 3 do that. First, add `output=none` to `Approved` and `Registered`:

```text
        step Approved output=none: Event == "signed in" and ...
        step Registered output=none: Event == "security info" and ...
```

Then replace the last two lines, the `where` and the `project`, with this one:

```text
| project User, Prompts, ApprovedAt, RuleAt = Time, Rule = Detail
```

Notice that there is **no threshold on prompts**. One is enough.

| User | Prompts | ApprovedAt | RuleAt | Rule |
| --- | ---: | --- | --- | --- |
| rosa.larson@contoso.com | 14 | 18 Nov 05:22:24 | 18 Nov 05:38:12 | Name=.; SubjectContainsWords=invoice,payment,wire; MoveToFolder=RSS Feeds; MarkAsRead=True |

One row, no false positives, and it would still work with an approval on the second prompt.

This is what each condition does, still with a single denied prompt:

| Rule | People |
| --- | ---: |
| At least one denied prompt this month | 923 |
| A success is the next sign-in within 10 minutes | 760 |
| Denied, approved from the same address, then an inbox rule within 24 hours | 11 |
| Add new security info in between | 3 |
| Shrink the 24 hours to 1 hour | 1 |

Change `Window` to `24h` and look at the two others, `liam.reyes` and `felix.vargas`. Each of them had one denied prompt, registered security info and later filed their newsletters: the right order, and innocent. **Order removes most of the coincidences. Time removes the rest.**

To be fair to `join`: a chain of joins with the same conditions also finds only Rosa. It returns 7 rows for the one attack, though, because every denied prompt in the 10 minutes before the approval becomes a row.

## Tune it

- **The gap between prompts.** 10 minutes fits this attacker, who asked about every 80 seconds. For a patient one, try `30m` and check what it does to your counts.
- **The same address.** Attackers who use a proxy network can change address between the prompt and the approval. If you drop the condition, expect the victim's own sign-ins to show up too. Comparing the country is a compromise.
- **Newer events replace older ones.** `scan` keeps one memory for each step. Say Rosa gets one new denied prompt and signs in normally before the inbox rule appears. In a version with only the steps denied, approved and inbox rule, the count then reads 1 instead of 14. With no threshold on prompts you still get the alert, which is another reason not to add one.
- **Leave out the step that's easiest to skip.** Not every attacker registers security info. In this lab, denied, approved and inbox rule within an hour finds only Rosa as well, so that's the version we use below.
- **`500121` isn't only "denied".** It means that the multifactor step wasn't completed. A prompt that nobody answered counts too, so read "denied" as "not approved".

## Take it to production

Both tables here are native to advanced hunting. `EntraIdSignInEvents` needs a Microsoft Entra ID P2 license, and `CloudAppEvents` needs Defender for Cloud Apps with the Microsoft 365 connector turned on.

```SQL
let Lookback = 4h;
let Rules = materialize(
    CloudAppEvents
    | where Timestamp > ago(Lookback)
    | where ActionType in ("New-InboxRule", "Set-InboxRule", "UpdateInboxRules") and isnotempty(AccountObjectId)
    | project Timestamp, ReportId, AccountObjectId, IP = IPAddress, Event = "inbox rule", Detail = tostring(RawEventData));
let People = Rules | distinct AccountObjectId;
let SignIns = EntraIdSignInEvents
    | where Timestamp > ago(Lookback)
    | where ErrorCode in (500121, 0) and AccountObjectId in (People)
    | project Timestamp, ReportId, AccountObjectId, IP = IPAddress, Event = iff(ErrorCode == 0, "signed in", "denied"), Detail = Application;
union SignIns, Rules
| partition hint.strategy=native by AccountObjectId (
    sort by Timestamp asc
    | scan declare (Prompts: long, ApprovedAt: datetime, SignInIP: string) with (
        step Denied output=none: Event == "denied"
            => Prompts = iff(isnull(Denied.Prompts) or Timestamp - Denied.Timestamp > 10m, 1, Denied.Prompts + 1);
        step Approved output=none: Event == "signed in" and IP == Denied.IP and Timestamp - Denied.Timestamp <= 10m
            => Prompts = Denied.Prompts, ApprovedAt = Timestamp, SignInIP = IP;
        step Hidden: Event == "inbox rule" and Timestamp - Approved.Timestamp <= 1h
            => Prompts = Denied.Prompts, ApprovedAt = Approved.Timestamp, SignInIP = Approved.SignInIP;
    ))
| project Timestamp, ReportId, AccountObjectId, Prompts, ApprovedAt, SignInIP, RuleIP = IP, Rule = Detail
```

What changed from the lab version:

- **Security info is gone,** so the query only needs two tables. If you have a Microsoft Sentinel workspace connected, `AuditLogs` is available too, and you can add the step back as in step 3.
- **It looks for three actions.** The name depends on the client, and Microsoft's own guidance looks for `New-InboxRule`, `Set-InboxRule` and `UpdateInboxRules`. Our lab only has the first one.
- **People are matched on `AccountObjectId`.** In the lab, `AccountId` holds the user principal name. Microsoft says that it can also hold other identifiers.
- **It returns `Timestamp` and `ReportId`.** `scan` returns the row that matched the last step, so both come from the inbox rule.

Before you turn it on:

- **Schedule it every hour, not every day.** This rule has no baseline, and an hourly custom detection on Defender data looks back four hours. The steps after the last prompt take 70 minutes at most, so a sequence that crosses the edge of one run is complete in the next. The runs [overlap](/courses/advanced-kql/01-toscalar-and-materialize/#take-it-to-production), which also helps with logs that arrive late.
- **Keep the simple rule too.** Five denied prompts in an hour is worth an alert even if nobody gave in. It can mean that somebody has the password.

{{< alert "lightbulb" >}}
Number matching makes this attack much harder, because the user has to type a number from the sign-in screen. Microsoft has it turned on for Microsoft Authenticator push notifications. Check who can still approve in another way.
{{< /alert >}}

## Your turn

At 05:26 the attacker registered security info for Rosa. At 05:30 they registered a device as well.

1. Use `scan` on `AuditLogs` to find everyone who did `User registered security info` and then `Register device` within 10 minutes, from the same address. How many people is that?
2. Order and timing aren't enough this time. What would you add to get down to Rosa?

<details>
<summary>Show the answer</summary>

```SQL
AuditLogs
| where OperationName in ("User registered security info", "Register device")
| project Time = TimeGenerated, OperationName, User = tostring(InitiatedBy.user.userPrincipalName), IP = tostring(InitiatedBy.user.ipAddress)
| partition hint.strategy=native by User (
    sort by Time asc
    | scan declare (InfoAt: datetime) with (
        step Info output=none: OperationName == "User registered security info";
        step Device: OperationName == "Register device" and IP == Info.IP and Time - Info.Time <= 10m => InfoAt = Info.Time;
    ))
| summarize Sequences = count(), People = dcount(User), Rosa = countif(User == "rosa.larson@contoso.com")
```

It's 41 people, and Rosa is one of them. This is also what getting a new laptop looks like.

The steps are ordinary, so you need to know something about the **person or the place**. For example, how many people use the address?

```text
let KnownAddresses = AuditLogs
    | extend IP = tostring(InitiatedBy.user.ipAddress)
    | summarize People = dcount(tostring(InitiatedBy.user.userPrincipalName)) by IP
    | where People >= 10
    | project IP;
```

Put that in front of the query, and replace the `summarize` at the end with these two lines:

```text
| where IP !in (KnownAddresses)
| project User, InfoAt, DeviceAt = Time, IP
```

Now it's only Rosa. In this lab all the ordinary changes come from the three offices. If your people set up laptops at the kitchen table, compare with the addresses or countries that this person used before. [Module 4](/courses/advanced-kql/04-rare-and-first-seen/) shows how.

</details>

## Read more

- [scan operator](https://learn.microsoft.com/kusto/query/scan-operator), [partition operator](https://learn.microsoft.com/kusto/query/partition-operator), [prev()](https://learn.microsoft.com/kusto/query/prev-function) and [row_window_session()](https://learn.microsoft.com/kusto/query/row-window-session-function) on Microsoft Learn
- [How number matching works in push notifications](https://learn.microsoft.com/entra/identity/authentication/how-to-mfa-number-match)
- [Alert classification for suspicious inbox manipulation rules](https://learn.microsoft.com/defender-xdr/alert-grading-playbook-inbox-manipulation-rules)
- [Create custom detection rules](https://learn.microsoft.com/defender-xdr/custom-detection-rules), including how far back each schedule looks

---

This page and its files are on [GitHub](https://github.com/AttacktheSOC/advanced-kql-for-security/tree/main/lessons/09-order-and-timing).
