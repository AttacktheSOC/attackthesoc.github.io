+++
title = "Module 4: Rare and first seen with dcount(), arg_min(), leftanti and hll()"
description = "Find the command nobody in the company has run before, without drowning in one-off installers."
weight = 40
tags = ["KQL", "Advanced KQL"]
authors = ["Dylan Tenebruso"]
showTableOfContents = true
showDate = false
invertPagination = true
summary = "Find the command nobody in the company has run before, without drowning in one-off installers."
draft = false
+++

- **You'll find:** Excel starting a program it has never started before, followed by someone looking around the domain.
- **Functions:** `dcount()`, `arg_min()`, `join kind=leftanti`, `replace_regex()`, `hll()`, `hll_merge()`, `dcount_hll()`
- **Table:** `DeviceProcessEvents`
- **Before you start:** [set up your lab](/courses/advanced-kql/setup/). [Module 1](/courses/advanced-kql/01-toscalar-and-materialize/) explains `materialize()`, and [module 2](/courses/advanced-kql/02-what-normal-looks-like/) explains `lookup`.

## The situation

Malware tends to be on one computer. Normal software tends to be on hundreds. So hunters count how many devices run each program and read the list from the bottom. It's called stack counting, or "least frequency of occurrence" if you're billing by the hour.

```SQL
DeviceProcessEvents
| summarize Devices = dcount(DeviceId), Times = count() by FileName
| where Devices <= 3
| extend Kind = iff(FileName startswith "setup_", "installers named setup_<number>.exe", FileName)
| summarize Programs = count(), Times = sum(Times) by Kind
| order by Programs desc
```

| Kind | Programs | Times |
| --- | ---: | ---: |
| installers named setup_&lt;number&gt;.exe | 311 | 388 |
| nltest.exe | 1 | 2 |
| setspn.exe | 1 | 1 |
| whoami.exe | 1 | 1 |

That's 314 rare programs, and 311 of them are installers with a number in the name. Everybody downloads something odd now and then. If you triage them one by one, you'll reach the interesting ones on Thursday.

There's a second problem, and it's quieter. The attack in this data started with `rundll32.exe`, and that's **not on the list**. It can't be. Windows runs it all the time, on nearly every device. An attacker who only uses tools that come with Windows never looks rare by name.

## When to use it

| Reach for | When | Security example |
| --- | --- | --- |
| `dcount()` by device | You want to know how widespread something is | "How many computers run this?" |
| `arg_min()` | You want the whole first event: when, where, who and the command line | Patient zero for a file, the first use of an admin tool |
| `join kind=leftanti` | You have today's list and an older list, and want only what's new | Programs, domains, countries or service accounts never seen before today |
| `hll()` and `hll_merge()` | You need distinct counts that you can combine later without reading the raw data again | A 90-day count of devices, built from 90 small daily summaries |

### When not to use it

- **You already know it's bad.** `setspn -Q */*` from a Finance laptop deserves its own rule. Write that rule, and use rarity for the things you didn't think of.
- **Everything is rare.** File names with random characters, temporary folders and command lines with a timestamp in them are unique every time. Clean them up first, as in step 2, or count something else.
- **You don't need sketches if one `dcount()` over the raw table finishes in time.** Use that. `hll()` is for distinct counts that you have to combine later.
- **You've just started collecting.** On the first day everything is new.
- **The attacker is everywhere.** Ransomware pushed to 900 computers by group policy isn't rare. Look for a sudden jump in the number of devices.

## How it works

**Prevalence** is how many different devices something was seen on. Count devices and not events: one broken computer can start the same program 10,000 times, and it's still one computer.

**First seen** adds time. A program can be rare because it's odd, or because it's new. A rule that runs every day mostly cares about new.

The chart shows how many parent and child pairs (which program started which) were seen for the first time on each day.

{{< chart >}}
type: 'bar',
data: {"labels": ["Mon 2 Nov", "Tue 3 Nov", "Wed 4 Nov", "Thu 5 Nov", "Fri 6 Nov", "Sat 7 Nov", "Sun 8 Nov", "Mon 9 Nov", "Tue 10 Nov", "Wed 11 Nov", "Thu 12 Nov", "Fri 13 Nov", "Sat 14 Nov", "Sun 15 Nov", "Mon 16 Nov", "Tue 17 Nov", "Wed 18 Nov", "Thu 19 Nov", "Fri 20 Nov", "Sat 21 Nov", "Sun 22 Nov", "Mon 23 Nov", "Tue 24 Nov", "Wed 25 Nov", "Thu 26 Nov", "Fri 27 Nov", "Sat 28 Nov", "Sun 29 Nov", "Mon 30 Nov"], "datasets": [{"label": "New pairs", "data": [13, 11, 10, 16, 16, 11, 11, 14, 19, 14, 18, 6, 8, 7, 14, 5, 15, 16, 11, 2, 5, 13, 9, 14, 12, 5, 4, 3, 8], "backgroundColor": "#257de0", "borderWidth": 0, "grouped": false, "barPercentage": 0.9, "categoryPercentage": 1, "order": 2}, {"type": "line", "label": "New pairs after numbers in names are removed", "data": [0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], "borderColor": "#f47230", "backgroundColor": "#f47230", "borderWidth": 2, "pointRadius": 0, "order": 1}]},
options: {
  animation: false,
  interaction: { mode: 'index', intersect: false },
  plugins: { title: { display: true, color: document.documentElement.classList.contains('dark') ? '#d4d4d4' : '#525252', text: "Parent and child processes seen for the first time, per day (UTC)" }, legend: { labels: { color: document.documentElement.classList.contains('dark') ? '#d4d4d4' : '#525252' } }, tooltip: { filter: (item) => item.raw !== null } },
  scales: {
    x: { grid: { display: false }, ticks: { color: document.documentElement.classList.contains('dark') ? '#d4d4d4' : '#525252', autoSkip: false, maxRotation: 0, callback: (value) => ({"0": "2 Nov", "3": "5 Nov", "6": "8 Nov", "9": "11 Nov", "12": "14 Nov", "15": "17 Nov", "18": "20 Nov", "21": "23 Nov", "24": "26 Nov", "27": "29 Nov"})[value] ?? null } },
    y: { grid: { color: document.documentElement.classList.contains('dark') ? '#404040' : '#e5e5e5' }, ticks: { color: document.documentElement.classList.contains('dark') ? '#d4d4d4' : '#525252' }, beginAtZero: true, max: 20 }
  }
}
{{< /chart >}}

<p class="text-sm text-neutral">New pairs of parent and child processes per day from 2 to 30 November. Every day has between 2 and 19 new pairs. After numbers in file names are removed, only 10 November has 1 and 18 November has 4.</p>

Look at the blue bars alone. Something brand new happens every single day, and the day of the attack, 18 November, isn't even the tallest. **Rare and new is what a normal day looks like.** The orange line shows what's left after one small cleanup, which is step 2.

## Build it step by step

### Step 1: Count pairs, not names

`rundll32.exe` is everywhere. `rundll32.exe` **started by Excel** is another story. Put the parent into the group:

```SQL
DeviceProcessEvents
| summarize Devices = dcount(DeviceId), Times = count() by InitiatingProcessFileName, FileName
| where Devices <= 3 and FileName !startswith "setup_"
```

| InitiatingProcessFileName | FileName | Devices | Times |
| --- | --- | ---: | ---: |
| excel.exe | rundll32.exe | 1 | 1 |
| rundll32.exe | whoami.exe | 1 | 1 |
| rundll32.exe | nltest.exe | 1 | 1 |
| rundll32.exe | setspn.exe | 1 | 1 |
| powershell.exe | nltest.exe | 1 | 1 |

Five pairs, and Excel is there now. But `!startswith "setup_"` is cheating. Without that filter there are 316 rows. And an exclusion by name is a gift: any attacker who calls their file `setup_1.exe` becomes invisible.

### Step 2: Clean up the names before you count

Those installers aren't 311 different things. They're one thing with a different number each time. `replace_regex()` swaps everything that matches a pattern, and `\d+` matches one or more digits. Replace them with a `#` and let the names pile up together:

```SQL
DeviceProcessEvents
| extend Parent = replace_regex(InitiatingProcessFileName, @"\d+", "#"), Child = replace_regex(FileName, @"\d+", "#")
| summarize Devices = dcount(DeviceId), arg_min(Timestamp, DeviceName, AccountName, ProcessCommandLine) by Parent, Child
| where Devices <= 3
| order by Timestamp asc
```

| Parent | Child | Devices | Timestamp | DeviceName | AccountName | ProcessCommandLine |
| --- | --- | ---: | --- | --- | --- | --- |
| powershell.exe | nltest.exe | 1 | 10 Nov 17:20 | wks-0077.contoso.com | lena.mercer | nltest /sc_verify:contoso |
| excel.exe | rundll#.exe | 1 | 18 Nov 15:41 | wks-0417.contoso.com | rosa.larson | rundll32.exe C:\Users\Public\msupd.dat,Start |
| rundll#.exe | whoami.exe | 1 | 18 Nov 15:44 | wks-0417.contoso.com | rosa.larson | whoami /all |
| rundll#.exe | nltest.exe | 1 | 18 Nov 15:45 | wks-0417.contoso.com | rosa.larson | nltest /dclist:contoso |
| rundll#.exe | setspn.exe | 1 | 18 Nov 15:46 | wks-0417.contoso.com | rosa.larson | setspn -Q \*/\* |

You're down to five rows, and you didn't exclude anything. `setup_#.exe` was started on 323 devices, so it's common, and it took itself off the list. `rundll32.exe` turned into `rundll#.exe`, which looks silly and does no harm.

`arg_min(Timestamp, ...)` kept the first event for each pair, with all its details from that one row. `min(Timestamp)` with `take_any(DeviceName)` could give you the time from one computer and the name of another.

Be honest about what this costs. A bad file named `setup_999.exe` and started by a double-click now sits in the pile with the rest. You traded one narrow blind spot for a readable list. File hashes and signatures are the right tool for that file, and the production section has a way to get them.

### Step 3: Only what's new today

Reading the same rare list every morning gets old. Split the data into before and today, and keep what's only in today:

```SQL
let Today = datetime(2026-11-18);
let Events = materialize(
    DeviceProcessEvents
    | where Timestamp < Today + 1d
    | summarize Devices = dcount(DeviceId), Times = count() by InitiatingProcessFileName, FileName, IsToday = Timestamp >= Today
    | extend Parent = replace_regex(InitiatingProcessFileName, @"\d+", "#"), Child = replace_regex(FileName, @"\d+", "#"));
Events
| where IsToday
| join kind=leftanti (Events | where not(IsToday)) on Parent, Child
| project InitiatingProcessFileName, FileName, Devices, Times
```

| InitiatingProcessFileName | FileName | Devices | Times |
| --- | --- | ---: | ---: |
| excel.exe | rundll32.exe | 1 | 1 |
| rundll32.exe | whoami.exe | 1 | 1 |
| rundll32.exe | nltest.exe | 1 | 1 |
| rundll32.exe | setspn.exe | 1 | 1 |

`leftanti` returns the rows on the left that have no match on the right. It's the "not in" of joins. Here that means today's pairs that nobody had seen in the 17 days before.

Notice that `Devices <= 3` is gone. A pair that shows up on 50 computers on its first day isn't rare, but you'd still want to know about it. On this day every new pair is on one device, so the limit wouldn't change a thing. If a software rollout floods the list, put it back.

Without the cleanup, the same day gives 15 new pairs, and 11 of them are installers.

### Step 4: Rare isn't bad, so ask for a second reason

Set `Today` to `datetime(2026-11-10)` in the query above and you get one row: `powershell.exe` starting `nltest.exe`. It's rare, it's new, and attackers do love `nltest`. Here's the full picture of both computers:

| | wks-0077, 10 November | wks-0417, 18 November |
| --- | --- | --- |
| Who | lena.mercer, IT | rosa.larson, Finance |
| Command | `nltest /sc_verify:contoso` | `nltest /dclist:contoso` |
| What it does | Checks this computer's secure channel to the domain | Lists the domain controllers |
| Started by | PowerShell | `rundll32.exe`, which was started by Excel |
| Other rare things that day | None | Three |

Lena was fixing a computer. The last line of that table is the one you can turn into a query. **One rare thing is a Tuesday. Several rare things on one computer on the same day is a story.**

```SQL
let Rare = DeviceProcessEvents
    | summarize Devices = dcount(DeviceId) by InitiatingProcessFileName, FileName
    | where Devices <= 3;
DeviceProcessEvents
| lookup kind=inner Rare on InitiatingProcessFileName, FileName
| summarize RarePairs = dcount(strcat(InitiatingProcessFileName, FileName)), First = min(Timestamp), Last = max(Timestamp), Started = make_set(FileName) by DeviceName, Day = bin(Timestamp, 1d)
| where RarePairs >= 3
```

| DeviceName | Day | RarePairs | First | Last | Started |
| --- | --- | ---: | --- | --- | --- |
| wks-0417.contoso.com | 18 Nov | 4 | 15:41:07 | 15:46:40 | rundll32.exe, whoami.exe, nltest.exe, setspn.exe |

One computer in the whole month, and four events in under six minutes. The cleanup is left out on purpose: even with all 311 installers in the list, no other device has more than two rare pairs in a day.

This is what each step left you with, across 1,200 devices and 30 days:

| Rule | What you'd have to read |
| --- | ---: |
| Program on 3 devices or fewer | 314 programs, without the Excel event |
| Pair on 3 devices or fewer | 316 pairs |
| The same, with numbers removed | 5 pairs on 2 devices |
| 3 or more rare pairs on one device in a day | 1 device |

{{< alert "lightbulb" >}}
The chain rule needs the attacker to be busy. If they had stopped after the first event, only the pair of Excel and `rundll32.exe` would be left, and that's one of the five rows from step 2. Keep that short list as a daily hunt, and make the chain rule the alert.
{{< /alert >}}

For this exact attack, a simpler rule also works: "an Office app started `rundll32.exe`". Write that one too. Rarity earns its place with the pair that isn't in anybody's list yet.

The command line gives you more reasons to worry. `C:\Users\Public` is a folder every user can write to, `rundll32.exe` normally loads `.dll` files and not a `.dat`, and all 299,911 other runs of `rundll32.exe` this month belong to `system`. This one belongs to `rosa.larson`. Less than two minutes later the same computer starts talking to an address nobody else uses, and [module 8](/courses/advanced-kql/08-beaconing/) picks up from there.

### Step 5: Make it cheap with hll()

In step 2, the regular expression ran on all six million rows, twice. There are only a few hundred different pairs, so it would be smarter to count first and clean up after. But then you're stuck: `setup_6.exe` ran on 4 devices and `setup_155.exe` on 3, and you can't say that makes 7, because some of them might be the same computer.

Distinct counts don't add up. See for yourself, with the printing helper that Excel starts on every workstation:

```SQL
DeviceProcessEvents
| where InitiatingProcessFileName == "excel.exe" and FileName == "splwow64.exe"
| summarize DailyDevices = dcount(DeviceId), Sketch = hll(DeviceId) by Day = bin(Timestamp, 1d)
| summarize AddedUp = sum(DailyDevices), Merged = dcount_hll(hll_merge(Sketch))
```

| AddedUp | Merged |
| ---: | ---: |
| 27899 | 1000 |

Adding the days gives 27,899 devices in a company that has 1,200. Merging gives 1,000, which is right.

`hll()` makes a **sketch**: a small summary of which values it has seen, without keeping the full list. `hll_merge()` combines sketches, and a device that's in both is counted once. `dcount_hll()` reads the number out. It's the same method that `dcount()` uses inside, stopped halfway so you can finish later.

Now count first and clean up second:

```SQL
DeviceProcessEvents
| summarize Sketch = hll(DeviceId), First = min(Timestamp) by InitiatingProcessFileName, FileName
| extend Parent = replace_regex(InitiatingProcessFileName, @"\d+", "#"), Child = replace_regex(FileName, @"\d+", "#")
| summarize Devices = dcount_hll(hll_merge(Sketch)), First = min(First) by Parent, Child
| where Devices <= 3
| order by First asc
```

You get the same five pairs. The regular expression ran on 338 rows and not on six million, and in our lab it took about a third as long as the same query without sketches.

The bigger win is history: save one sketch per pair per day, and a 90-day count reads small summaries and skips the raw events. In Microsoft Sentinel a summary rule can save query results to a table on a schedule, but its documentation doesn't mention sketches, so try a small one first and keep it easy to rebuild, because the format of a sketch can change over time.

{{< alert "lightbulb" >}}
`dcount()` and `hll()` are estimates for big numbers. With the default accuracy they're exact up to about 1,000 values, and after that the typical error is 0.8%. That's why `svchost.exe` shows 1,198 devices in a lab that has 1,200. For rarity it doesn't matter, because small counts are exact.
{{< /alert >}}

## Tune it

- **How rare is rare?** Three devices out of 1,200 is 0.25%. In a company of 50,000, use a share and not a number, and look at the list before you choose.
- **Clean up more than digits.** Real names contain version numbers, user names, random letters and `(1)`. Keep the cleanup as small as you can, because everything you merge is a place to hide.
- **Compare similar computers.** A tool that's normal on 40 servers looks rare in a company of laptops. Count servers and workstations separately.
- **New software.** On the day IT starts a rollout, many new pairs appear on a few pilot machines, and all of them are rare. Check whether the number of devices keeps growing.
- **Longer chains.** Counting by day cuts a chain that crosses midnight in two. A rolling 24-hour window, as in the production version, moves the cut to the time your rule runs. It doesn't remove it.
- **Prove who started what.** This rule goes by device, day and file names. In your own data, match `InitiatingProcessUniqueId` to `ProcessUniqueId` to confirm that it was the same `rundll32.exe`. The lab doesn't have those columns, and its process IDs don't link the steps of this chain.
- **Order.** This rule doesn't care which event came first. When the order matters, use `scan`, which is [module 9](/courses/advanced-kql/09-order-and-timing/).

## Take it to production

`DeviceProcessEvents` is filled by Microsoft Defender for Endpoint. This is the chain rule, with the cheap baseline from step 5:

```SQL
let NewRare = DeviceProcessEvents
    | where Timestamp > ago(30d)
    | where isnotempty(InitiatingProcessFileName) and isnotempty(FileName)
    | summarize Sketch = hll(DeviceId), First = min(Timestamp) by RawParent = tolower(InitiatingProcessFileName), RawChild = tolower(FileName)
    | extend Parent = replace_regex(RawParent, @"\d+", "#"), Child = replace_regex(RawChild, @"\d+", "#")
    | summarize Devices = dcount_hll(hll_merge(Sketch)), First = min(First) by Parent, Child
    | where First > ago(1d) and Devices <= 3
    | project Parent, Child, Devices;
DeviceProcessEvents
| where Timestamp > ago(1d)
| extend Parent = replace_regex(tolower(InitiatingProcessFileName), @"\d+", "#"), Child = replace_regex(tolower(FileName), @"\d+", "#")
| lookup kind=inner NewRare on Parent, Child
| summarize arg_max(Timestamp, ReportId, DeviceName), FirstEvent = min(Timestamp), RarePairs = dcount(strcat(Parent, " > ", Child)), Started = make_set(FileName, 20), Commands = make_set(ProcessCommandLine, 20), Accounts = make_set(AccountName, 5) by DeviceId
| where RarePairs >= 3
```

What changed from the lab version:

- A pair must be **rare and new in the last day**. The other 29 days are the baseline.
- `tolower()` is there because `EXCEL.EXE` and `excel.exe` are different strings to KQL, and real logs contain both.
- It returns `DeviceId`, plus `Timestamp` and `ReportId` from the same event, so the alert is tied to the right device.

Three things to know before you turn it on:

- **Schedule it every 24 hours** ([why, and what to do about late events](/courses/advanced-kql/01-toscalar-and-materialize/#take-it-to-production)).
- **It reads 30 days of your busiest table.** Run it by hand first and look at the resource usage under the results. A query has 10 minutes to finish, and your tenant has a shared CPU quota. If it's too heavy, limit it to servers, or to parents such as Office apps and browsers.
- **The real world is messier.** You'll have thousands of rare pairs, and developers' computers will be in every list. Start with 3 rare pairs, look at a week of results, and expect to raise it.

**Get a second opinion on the file.** Your company is small next to the world. In advanced hunting, `invoke FileProfile("SHA1", 1000)` adds how often Microsoft has seen a file globally, when it was first seen, and who signed it. It takes up to 1,000 records, so use it at the end, on the short list. The lab has no file hashes, so you can't try it there.

You can also stop this one before it starts. Defender's attack surface reduction rule "Block all Office applications from creating child processes" covers Excel starting `rundll32.exe`. Test it in audit mode first, because some business add-ins do the same thing.

## Your turn

Rarity works on more than processes. Take the same idea to `SigninLogs`, where `Location` holds the country.

1. Which countries appear on or after 17 November and never before? Use `leftanti`, and count the accounts for each one.
2. Would "3 accounts or fewer" have found them? If not, what else could you count?

<details>
<summary>Show the answer</summary>

Same shape as step 3, with countries in place of pairs. `dcountif()` counts different values, but only in rows that meet a condition:

```SQL
let Start = datetime(2026-11-17);
let Countries = materialize(
    SigninLogs
    | summarize Accounts = dcount(UserPrincipalName), SignedIn = dcountif(UserPrincipalName, ResultType == "0") by Location, IsNew = TimeGenerated >= Start);
Countries
| where IsNew
| join kind=leftanti (Countries | where not(IsNew)) on Location
| project Location, Accounts, SignedIn
| order by Accounts desc
```

| Location | Accounts | SignedIn |
| --- | ---: | ---: |
| NL | 216 | 1 |
| RO | 210 | 0 |
| BR | 209 | 0 |
| VN | 208 | 0 |

Four new countries, and **none of them is rare**. Each one has more than 200 accounts, because this is the password spray from [module 1](/courses/advanced-kql/01-toscalar-and-materialize/), and a spray touches everybody. "3 accounts or fewer" would have hidden all four.

Now look at the last column. Count only the accounts that got in, and three countries drop to 0 and one drops to 1. That one is worth a closer look:

```SQL
SigninLogs
| where Location == "NL" and ResultType == "0"
| summarize SignIns = count(), arg_min(TimeGenerated, IPAddress, AppDisplayName) by UserPrincipalName
```

| UserPrincipalName | SignIns | TimeGenerated | IPAddress | AppDisplayName |
| --- | ---: | --- | --- | --- |
| rosa.larson@contoso.com | 61 | 18 Nov 05:22 | 198.19.203.77 | Microsoft 365 Portal |

Failures tell you who was attacked. The one account that succeeded tells you where to start. It's Rosa again, ten hours before Excel does something strange on Rosa's laptop, and [module 9](/courses/advanced-kql/09-order-and-timing/) shows what happened in the minutes before that sign-in.

</details>

## Read more

- [dcount()](https://learn.microsoft.com/kusto/query/dcount-aggregation-function), including the accuracy table, [arg_min()](https://learn.microsoft.com/kusto/query/arg-min-aggregation-function) and the [leftanti join](https://learn.microsoft.com/kusto/query/join-leftanti) on Microsoft Learn
- [hll()](https://learn.microsoft.com/kusto/query/hll-aggregation-function), [hll_merge()](https://learn.microsoft.com/kusto/query/hll-merge-aggregation-function) and [summary rules in Microsoft Sentinel](https://learn.microsoft.com/azure/sentinel/summary-rules)
- [FileProfile()](https://learn.microsoft.com/defender-xdr/advanced-hunting-fileprofile-function) and the [attack surface reduction rules](https://learn.microsoft.com/defender-endpoint/attack-surface-reduction-rules-reference)

---

This page and its files are on [GitHub](https://github.com/AttacktheSOC/advanced-kql-for-security/tree/main/lessons/04-rare-and-first-seen).
