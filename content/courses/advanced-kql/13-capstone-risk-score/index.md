+++
title = "Capstone: one risk score for the whole attack"
description = "Add up weak signals into one score, then measure honestly how well it works."
weight = 130
tags = ["KQL", "Advanced KQL"]
authors = ["Dylan Tenebruso"]
showTableOfContents = true
showDate = false
invertPagination = true
summary = "Add up weak signals into one score, then measure honestly how well it works."
draft = false
+++

- **You'll find:** almost every day of the attack on Rosa's account, at the top of a single list, along with an honest count of what the list misses.
- **Functions:** `union`, `lookup`, `make_set()`, `join kind=leftsemi`, plus most of what you've used so far
- **Tables:** seven of the lab's eight tables at once
- **Before you start:** [set up your lab](/courses/advanced-kql/setup/) and work through the other modules first. This one reuses their detections and doesn't explain them again.

## The situation

You've built a lot of detections by now. Some of them are sharp. Others are interesting and noisy, and you'd never let them wake anyone up. Here are three noisy ones, counted per day. Two count accounts, and the rare processes count computers:

```SQL
let NewCountry = SigninLogs
    | where ResultType == "0"
    | summarize First = min(TimeGenerated) by UserPrincipalName, Location
    | where First >= datetime(2026-11-08)
    | distinct Day = startofday(First), Account = tostring(split(UserPrincipalName, "@")[0])
    | extend Signal = "New country";
let InboxRule = CloudAppEvents
    | where ActionType == "New-InboxRule"
    | distinct Day = startofday(Timestamp), Account = tostring(split(AccountId, "@")[0])
    | extend Signal = "New inbox rule";
let RarePairs = DeviceProcessEvents
    | summarize Devices = dcount(DeviceId) by InitiatingProcessFileName, FileName
    | where Devices <= 3;
let RareProcess = DeviceProcessEvents
    | join kind=leftsemi RarePairs on InitiatingProcessFileName, FileName
    | distinct Day = startofday(Timestamp), Account = DeviceName
    | extend Signal = "Rare process pair";
union NewCountry, InboxRule, RareProcess
| summarize Alerts = count(), Accounts = dcount(Account) by Signal
| order by Alerts desc
```

| Signal | Alerts | Accounts |
| --- | ---: | ---: |
| New country | 1,271 | 733 |
| Rare process pair | 385 | 319 |
| New inbox rule | 238 | 214 |

That's 1,894 alerts in a month, and nearly all of them are people traveling, tidying their inbox and installing things. The usual answer is to switch the rules off. Then nobody notices that on 18 November, Rosa Larson's account signed in from a new country, created an inbox rule **and** started a rare process.

A rule that just looks for combinations isn't the answer either. A new country and a new inbox rule on the same day happened 12 times in November, and 11 of them were harmless.

**A risk score lets weak signals count without letting any of them shout.** It adds up what happened to one account on one day, and you look at the total. Don't expect it to turn weak signals into proof. In this lab, no day gets onto the final list without a strong signal, and step 4 counts that. What you get is the strong signals, in order, with everything else that happened to the same account next to them.

## When to use it

| Reach for | When | Security example |
| --- | --- | --- |
| A risk score | You have several weak signals that mean more together | New country, new inbox rule and a rare app on one account |
| A risk score | You have more alerts than people, and need an order to work in | Which of today's 30 accounts do you open first? |
| A risk score | One attack trips many rules, and you want one story | One row for Rosa instead of six separate alerts |

### When not to use it

- **One signal is enough to act on.** If you'd get out of bed for it, alert on it directly. Don't make it wait for company.
- **The order of events is what makes it bad.** A score adds things up and doesn't care which came first. Use `scan`, which is [module 9](/courses/advanced-kql/09-order-and-timing/).
- **You can't name the owner of the data.** A score needs one account or device to add things up for. A password spray across 640 accounts has no single owner.
- **You already have a good score.** Microsoft Sentinel's UEBA has an investigation priority score, and advanced hunting's `IdentityInfo` table has a `RiskScore` column. Look at those first. Build your own when you need to see the parts, or to include signals only you have.

## How it works

There are only four moving parts:

1. **A signal** is a small query that returns three columns: `Day`, `Account` and `Signal`. Whatever it looked at to get there, the output has the same shape.
2. **A weight** is the number of points that a signal is worth.
3. **The score** is the sum of the points for one account on one day. Each signal counts once a day, so ten rare processes are worth the same as one. Without that rule, the noisiest signal wins.
4. **The cutoff** is the score where you start looking.

The chart shows the result you're about to build.

{{< chart >}}
type: 'bar',
data: {"labels": ["Sun 1 Nov", "Mon 2 Nov", "Tue 3 Nov", "Wed 4 Nov", "Thu 5 Nov", "Fri 6 Nov", "Sat 7 Nov", "Sun 8 Nov", "Mon 9 Nov", "Tue 10 Nov", "Wed 11 Nov", "Thu 12 Nov", "Fri 13 Nov", "Sat 14 Nov", "Sun 15 Nov", "Mon 16 Nov", "Tue 17 Nov", "Wed 18 Nov", "Thu 19 Nov", "Fri 20 Nov", "Sat 21 Nov", "Sun 22 Nov", "Mon 23 Nov", "Tue 24 Nov", "Wed 25 Nov", "Thu 26 Nov", "Fri 27 Nov", "Sat 28 Nov", "Sun 29 Nov", "Mon 30 Nov"], "datasets": [{"label": "Rosa Larson", "data": [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 135, 90, 90, 90, 65, 105, 40, 50, 40, 40, 40, 40, 40], "backgroundColor": "#257de0", "borderWidth": 0, "grouped": false, "barPercentage": 0.9, "categoryPercentage": 1, "order": 2}, {"type": "line", "label": "Highest score of any other account", "data": [10, 10, 25, 25, 25, 25, 10, 20, 20, 20, 20, 25, 20, 40, 40, 20, 10, 10, 10, 25, 10, 10, 20, 25, 25, 10, 10, 10, 10, 10], "borderColor": "#8a8a8a", "backgroundColor": "#8a8a8a", "borderWidth": 2, "pointRadius": 0, "order": 1}]},
options: {
  animation: false,
  interaction: { mode: 'index', intersect: false },
  plugins: { title: { display: true, color: document.documentElement.classList.contains('dark') ? '#d4d4d4' : '#525252', text: "Risk score per account per day" }, legend: { labels: { color: document.documentElement.classList.contains('dark') ? '#d4d4d4' : '#525252' } }, tooltip: { filter: (item) => item.raw !== null } },
  scales: {
    x: { grid: { display: false }, ticks: { color: document.documentElement.classList.contains('dark') ? '#d4d4d4' : '#525252', autoSkip: false, maxRotation: 0, callback: (value) => ({"0": "1 Nov", "3": "4 Nov", "6": "7 Nov", "9": "10 Nov", "12": "13 Nov", "15": "16 Nov", "18": "19 Nov", "21": "22 Nov", "24": "25 Nov", "27": "28 Nov"})[value] ?? null } },
    y: { grid: { color: document.documentElement.classList.contains('dark') ? '#404040' : '#e5e5e5' }, ticks: { color: document.documentElement.classList.contains('dark') ? '#d4d4d4' : '#525252' }, beginAtZero: true, max: 150 }
  }
}
{{< /chart >}}

<p class="text-sm text-neutral">Rosa Larson's risk score per day in November, with the highest score of any other account. Rosa scores 0 until 17 November, 135 on the 18th, 90 on the 19th to 21st, 65 on the 22nd, 105 on the 23rd, and 40 or 50 after that. The highest score of anybody else is 40, on 14 and 15 November.</p>

Rosa goes from nothing to 135 on the day the attacker gets in, because six signals fire at once. The two days when somebody else reaches 40 are the random domain names from [module 11](/courses/advanced-kql/11-is-it-really-different/).

## Build it step by step

### Step 1: Decide who owns a device

Sign-ins and mailboxes have an account name on them. Beacons and DNS lookups only have a device. To add them up, you need to know whose device it is. A good guess is the account that logs on at the keyboard the most:

```SQL
DeviceLogonEvents
| where ActionType == "LogonSuccess" and LogonType == "Interactive"
| summarize Logons = count() by DeviceName, AccountName
| summarize arg_max(Logons, AccountName), Accounts = count() by DeviceName
| where DeviceName in ("wks-0417.contoso.com", "wks-0388.contoso.com")
```

| DeviceName | Logons | AccountName | Accounts |
| --- | ---: | --- | ---: |
| wks-0388.contoso.com | 1,990 | cody.singh | 1 |
| wks-0417.contoso.com | 645 | rosa.larson | 1 |

This is where real environments get messy. In the lab, every laptop has exactly one user. Shared computers and kiosks don't, and servers have no owner at all, so the next query keeps the server's own name as the `Account`.

DNS lookups are one step further away, because `DnsEvents` only has the client's IP address. `DeviceLogonEvents` can translate it: every remote logon records the name **and** the address of the computer it came from. A list of the different pairs tells you which computer had which address. In the lab, each address belongs to one computer all month. In your network, addresses move around, so match on the time as well.

### Step 2: Put every signal in the same shape, then count

This is the longest query in the course, and you've met most of it before. Each block is a compact version of another module's detection. One new thing is `join kind=leftsemi`: it keeps the rows on the left that have a match on the right, and adds no columns. Here it means "keep only the processes that are on the rare list".

Run it, and look at how often each signal fires before you give it any points. Keep it open, because steps 3 and 4 only replace its last three lines.

```SQL
let Start = datetime(2026-11-01);
let End = datetime(2026-12-01);
let People = IdentityInfo | project Account = AccountName, AccountUpn, Department;
let Owners = DeviceLogonEvents
    | where ActionType == "LogonSuccess" and LogonType == "Interactive"
    | summarize Logons = count() by DeviceName, AccountName
    | summarize arg_max(Logons, AccountName) by DeviceName
    | project DeviceName, Owner = AccountName;
let Signins = materialize(
    SigninLogs
    | where ResultType in ("0", "500121")
    | project TimeGenerated, Account = tostring(split(UserPrincipalName, "@")[0]), ResultType, Location, AppDisplayName);
let NewCountry = Signins
    | where ResultType == "0"
    | summarize First = min(TimeGenerated) by Account, Location
    | where First >= Start + 7d
    | project Day = startofday(First), Account, Signal = "New country";
let DeniedMfa = Signins
    | where ResultType == "500121"
    | summarize Denied = count() by Account, Hour = bin(TimeGenerated, 1h)
    | where Denied >= 5
    | project Day = startofday(Hour), Account, Signal = "MFA denied again and again";
let UseByDay = Signins
    | where ResultType == "0"
    | distinct Day = startofday(TimeGenerated), Account, AppDisplayName
    | lookup kind=inner People on Account;
let RareApps = UseByDay
    | summarize Users = dcount(Account) by Department, AppDisplayName
    | lookup kind=inner (People | summarize Members = count() by Department) on Department
    | where Members >= 20 and 1.0 * Users / Members < 0.05
    | project Department, AppDisplayName;
let RareApp = UseByDay
    | join kind=leftsemi RareApps on Department, AppDisplayName
    | project Day, Account, Signal = "Rare app for the department";
let InboxRule = CloudAppEvents
    | where ActionType == "New-InboxRule"
    | project Day = startofday(Timestamp), Account = tostring(split(AccountId, "@")[0]), Signal = "New inbox rule";
let MailboxHour = CloudAppEvents
    | where ActionType == "MailItemsAccessed"
    | make-series Reads = count() default = 0 on Timestamp from Start to End step 1h by AccountId
    | extend Steady = series_multiply(2, series_pow(Reads, 0.5))
    | extend (Flag, Score, Baseline) = series_decompose_anomalies(Steady, 3, 168, "avg")
    | mv-expand Timestamp to typeof(datetime), Reads to typeof(long), Flag to typeof(int), Baseline to typeof(real)
    | where Flag == 1 and Reads - pow(max_of(Baseline, 0.0) / 2, 2) >= 10
    | project Day = startofday(Timestamp), Account = tostring(split(AccountId, "@")[0]), Signal = "Unusual mailbox hour";
let Downloads = CloudAppEvents
    | where ActionType == "FileDownloaded"
    | summarize Files = count() by AccountId, Day = startofday(Timestamp);
let Distances = Downloads
    | lookup kind=inner (Downloads | summarize Typical = percentile(Files, 50) by AccountId) on AccountId;
let BulkDownload = Distances
    | lookup kind=inner (Distances | summarize Spread = percentile(abs(Files - Typical), 50) by AccountId) on AccountId
    | where Files - Typical >= 50 and 0.6745 * (Files - Typical) / max_of(Spread, 1) > 3.5
    | project Day, Account = tostring(split(AccountId, "@")[0]), Signal = "Bulk download";
let RarePairs = DeviceProcessEvents
    | summarize Devices = dcount(DeviceId) by InitiatingProcessFileName, FileName
    | where Devices <= 3;
let RareProcess = DeviceProcessEvents
    | join kind=leftsemi RarePairs on InitiatingProcessFileName, FileName
    | project Day = startofday(Timestamp), DeviceName, Signal = "Rare process pair";
let RareHosts = DeviceNetworkEvents
    | where RemoteIPType == "Public"
    | summarize Devices = dcount(DeviceName), Connections = count() by RemoteUrl
    | where Devices <= 3 and Connections >= 20
    | project RemoteUrl;
let Beacon = DeviceNetworkEvents
    | where RemoteUrl in (RareHosts)
    | order by DeviceName asc, RemoteUrl asc, Timestamp asc
    | extend Gap = iff(DeviceName == prev(DeviceName) and RemoteUrl == prev(RemoteUrl), (Timestamp - prev(Timestamp)) / 1s, real(null))
    | summarize Connections = count(), percentiles(Gap, 25, 50, 75) by DeviceName, RemoteUrl, Day = startofday(Timestamp)
    | where Connections >= 20 and (percentile_Gap_75 - percentile_Gap_25) / percentile_Gap_50 < 0.35
    | project Day, DeviceName, Signal = "Beacon to a rare host";
let RandomNames = DnsEvents
    | where ResultCode == 3
    | summarize Missing = dcount(Name) by ClientIP, Day = startofday(TimeGenerated)
    | where Missing >= 100
    | lookup kind=inner (DeviceLogonEvents | where isnotempty(RemoteDeviceName) | distinct ClientIP = RemoteIP, DeviceName = RemoteDeviceName) on ClientIP
    | project Day, DeviceName, Signal = "Many names that don't exist";
let Hops = DeviceLogonEvents
    | where ActionType == "LogonSuccess" and isnotempty(RemoteDeviceName)
    | summarize First = min(Timestamp) by Source = RemoteDeviceName, Target = DeviceName
    | where First >= Start + 7d;
let NewPath = Hops
    | make-graph Source --> Target with_node_id = Device
    | graph-match cycles = none (a)-[h*3..5]->(b)
        project DeviceName = a.Device, Times = map(h, First)
    | where tostring(Times) == tostring(array_sort_asc(Times)) and todatetime(Times[-1]) - todatetime(Times[0]) < 4h
    | project Day = startofday(todatetime(Times[0])), DeviceName, Signal = "New path of 3 or more hops";
let FromDevices = union RareProcess, Beacon, RandomNames, NewPath
    | lookup kind=leftouter Owners on DeviceName
    | project Day, Account = coalesce(Owner, DeviceName), Signal;
let Signals = materialize(
    union NewCountry, DeniedMfa, RareApp, InboxRule, MailboxHour, BulkDownload, FromDevices
    | distinct Day, Account, Signal);
Signals
| summarize PersonDays = count(), Accounts = dcount(Account) by Signal
| order by PersonDays desc
```

| Signal | PersonDays | Accounts |
| --- | ---: | ---: |
| New country | 1,271 | 733 |
| Rare process pair | 385 | 319 |
| New inbox rule | 238 | 214 |
| Unusual mailbox hour | 16 | 14 |
| Beacon to a rare host | 13 | 1 |
| Rare app for the department | 6 | 1 |
| Many names that don't exist | 2 | 1 |
| Bulk download | 1 | 1 |
| MFA denied again and again | 1 | 1 |
| New path of 3 or more hops | 1 | 1 |

`PersonDays` counts each account once per day. Two rare processes on one laptop on the same day are one.

Read this table before you argue about weights. "New country" fires on 1,271 account-days in the 23 days it can fire, which is about 55 a day. Whatever it's worth, it can't be worth an alert.

Three choices in there are easy to miss:

- **`New country` skips the first week.** On 1 November, every country is new.
- **Rare apps, rare processes, rare hosts and typical downloads are judged over the whole month,** including days that hadn't happened yet. That's fine when you're looking back. The production version can't do it.
- **Some signals are looser than in their own module.** One odd mailbox hour is enough here, and [module 6](/courses/advanced-kql/06-seasonality-and-anomalies/) wants two. Installers with a number in their name each count as rare, and [module 4](/courses/advanced-kql/04-rare-and-first-seen/) merges them. A rare app doesn't have to be new. A signal in a score is allowed to be noisy, as long as its points are low.

### Step 3: Give each signal a weight you can defend

You could just count signals and flag anyone with two or more on the same day. Try it on this data and you get 33 account-days, of which 26 are harmless pairs, such as a trip and an inbox rule. It also misses the laptop with the random domain names, which only trips one signal, but a very good one.

So signals need different weights. You don't need clever math for this. Ask one question about each signal: **if this were the only thing I saw, what would I do?**

| Points | What you'd do | Signals |
| ---: | --- | --- |
| 10 | Nothing. It happens all day | New country, new inbox rule, rare process pair |
| 25 | Have a look if it's quiet | Rare app for the department, unusual mailbox hour, bulk download |
| 40 | Look today | MFA denied again and again, beacon to a rare host, many names that don't exist, new path of 3 or more hops |

Then pick a cutoff. **We use 30.** One strong signal is enough to reach it. So are a medium one and a weak one, or three weak ones. Two weak ones aren't.

A cutoff of 40 looks tidier, and it's a cliff. It's exactly what one strong signal is worth, so if you ever lower those weights to 39, eight of the 15 rows below disappear. Leave some room between the cutoff and the weights around it. In this query, every cutoff from 26 to 40 returns the same rows. The lower one isn't free, though: it lets in a medium signal plus a weak one, and the [production test](#take-it-to-production) shows what that can cost.

In the query from step 2, replace the last three lines (from `Signals` to `| order by PersonDays desc`) with this. `datatable` is a small table that you type into the query:

```text
let Weights = datatable(Signal: string, Points: int) [
    "New country", 10,
    "New inbox rule", 10,
    "Rare process pair", 10,
    "Rare app for the department", 25,
    "Unusual mailbox hour", 25,
    "Bulk download", 25,
    "MFA denied again and again", 40,
    "Beacon to a rare host", 40,
    "Many names that don't exist", 40,
    "New path of 3 or more hops", 40];
let Scores = Signals
    | lookup kind=inner Weights on Signal
    | summarize Score = sum(Points), Why = make_set(Signal) by Day, Account;
Scores
| where Score >= 30
| order by Score desc, Day asc
```

| Day | Account | Score | Why |
| --- | --- | ---: | --- |
| 18 Nov | rosa.larson | 135 | Denied MFA, beacon, rare app, new country, new inbox rule, rare process |
| 23 Nov | rosa.larson | 105 | Beacon, new path, rare app |
| 19, 20 and 21 Nov | rosa.larson | 90 | Beacon, rare app, unusual mailbox hour |
| 22 Nov | rosa.larson | 65 | Beacon, rare app |
| 25 Nov | rosa.larson | 50 | Beacon, rare process |
| 14 and 15 Nov | cody.singh | 40 | Many names that don't exist |
| 24 and 26 to 30 Nov | rosa.larson | 40 | Beacon |

Days with the same score and reasons share a line here.

That's 15 account-days for a month and 1,000 employees. The top seven are all Rosa, in an order that makes sense: the day the attacker got in, then the day they reached the domain controller, then the three days they spent in the mailbox.

`Why` matters as much as the number. A score of 90 tells an analyst nothing. "Beacon, rare app and unusual mailbox hour" tells them where to start.

### Step 4: Measure it

It looks great, which is exactly when you should be suspicious. You know what was planted, so you can check. Two terms you'll need:

- **Precision:** of everything you flagged, how much was really an attack?
- **Recall:** of everything that was an attack, how much did you flag?

The list of bad account-days comes from the [answer key](https://github.com/AttacktheSOC/advanced-kql-for-security/blob/main/answers/planted-attacks.md). It has 36: 14 for Rosa from the day the password was guessed, 19 for felix.joshi, 2 for wks-0388 (cody.singh's laptop) and 1 for hana.ellison.

Keep `Weights` and `Scores` from step 3, and replace the last three lines (from `Scores` to `| order by Score desc, Day asc`) with this:

```text
let Truth = union
    (range Day from datetime(2026-11-17) to datetime(2026-11-30) step 1d | extend Account = "rosa.larson"),
    (range Day from datetime(2026-11-14) to datetime(2026-11-15) step 1d | extend Account = "cody.singh"),
    (print Day = datetime(2026-11-12), Account = "hana.ellison"),
    (range Day from datetime(2026-11-04) to datetime(2026-11-30) step 1d | where dayofweek(Day) between (1d .. 5d) | extend Account = "felix.joshi");
let AllBadDays = toscalar(Truth | count);
datatable(Cutoff: int) [60, 40, 30, 25]
| extend Key = 1
| join kind=inner (Scores | join kind=leftouter (Truth | extend Bad = 1) on Day, Account | extend Key = 1) on Key
| where Score >= Cutoff
| summarize Flagged = count(), Attack = countif(Bad == 1), PeopleFound = dcountif(Account, Bad == 1) by Cutoff
| extend Precision = round(100.0 * Attack / Flagged), Recall = round(100.0 * Attack / AllBadDays)
| order by Cutoff desc
```

`Truth` is the answer key as a table. `Key` is the same on both sides, so the join pairs every score with every cutoff.

| Cutoff | Flagged | Attack | PeopleFound | Precision | Recall |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 60 | 6 | 6 | 1 | 100% | 17% |
| 40 | 15 | 15 | 2 | 100% | 42% |
| 30 | 15 | 15 | 2 | 100% | 42% |
| 25 | 29 | 16 | 3 | 55% | 44% |

Going from 30 to 25 finds one more person, hana.ellison and the 850 files, and costs 13 false alarms. Those 13 are all people with one odd hour in their mailbox. Whether that's a good deal depends on how many people you have to look at them, not on math.

**Count people as well as days.** The 15 correct days are only two attacks. One beacon on Rosa's laptop is behind 13 of them, and the random names on Cody's are the other two. The answer key has four people in it, and the score finds two.

Now read the recall column, because that's the uncomfortable part. **At a cutoff of 30, the score misses 58% of the bad days.** Here's what it can't see:

| Missed | Why |
| --- | --- |
| felix.joshi, 19 days | Downloads grew by about 6.7 files each workday. No signal here looks for slow growth, so the score stays at 0 while the downloads climb. That's [module 7](/courses/advanced-kql/07-slow-changes/) |
| hana.ellison, 12 November | One medium signal on one day. It needs a lower cutoff or a rule of its own |
| Rosa, 17 November | The password was guessed, but MFA stopped the sign-in, and no signal here covers that |
| The password spray itself | It hit 640 accounts once or twice each. Nobody's personal score moves. That's [module 1](/courses/advanced-kql/01-toscalar-and-materialize/) |
| srv-app12 going silent | A score adds up things that happened, and this is something that didn't. That's [module 5](/courses/advanced-kql/05-time-as-a-series/) |

A score only knows about the signals you feed it. Keep the rules it can't replace.

{{< alert "lightbulb" >}}
Don't take the 100% precision home with you. We picked the signals, the weights and the cutoff while knowing the answers, and tested them on the same month. Several of these signals never fire on a harmless account in the lab, and they will in your network.

The weak and medium signals didn't add a single day here either. Every one of the 15 days has a strong signal on it. Of the 1,878 account-days without one, the highest score is 25. So alerting on each of the four strongest signals by itself would find the same 15 days. What the score adds is the order, the reasons, and one row a day for Rosa instead of up to six. If you lose a strong signal, the others start to matter, and you'll try that at the end.
{{< /alert >}}

### Step 5: Look for the ways weights go wrong

- **One event gets counted three times.** On 18 November, Rosa gets points for denied MFA, a new country and a rare app. All three come from the same attacker's sign-ins on the same day. Together they're worth 75 points, and that isn't three independent pieces of evidence. If one kind of log dominates your list, count only the highest weight from each table.
- **Weak signals pile up.** Every new 10-point signal raises everyone's total, and at 30 it only takes three of them on one day. Check the harmless scores again each time you add one.
- **Rare gets confused with bad.** The rare process on Rosa's laptop on 25 November is a harmless installer. It still adds 10 points and a wrong reason to a day that was bad anyway.
- **Yesterday's incident sets the weights.** It's tempting to raise whatever would have caught the last attack. Change a weight only after you count what it does to everyone else.

## Tune it

- **Look at the harmless scores first.** In the lab, 1,838 account-days score 10, 26 score 20, and 13 harmless ones score 25. Put the cutoff above the crowd, and not right on top of a weight.
- **Slow attacks.** Add up different signals over seven days instead of one. An attacker who does one odd thing a day never has a bad day, but might have a bad week.
- **Important accounts.** The same behavior matters more on a domain admin. Add points for the account itself, but only when at least one signal fired. Otherwise your admins sit at the top forever.
- **Repeats.** Rosa's beacon scores 40 every day until someone deals with it. Decide whether you want the reminder, or only a new alert when `Why` changes.
- **Feedback.** Write down how each flagged account turned out. After a few weeks, you can count how often each signal was right, and stop guessing.

## Take it to production

This version runs in advanced hunting on native Defender tables, scores the last 24 hours, and uses the time before that as the baseline. `EntraIdSignInEvents` needs a Microsoft Entra ID P2 license, `CloudAppEvents` needs Defender for Cloud Apps, and the device tables need Defender for Endpoint.

<details>
<summary>Show the production query</summary>

```SQL
let Today = ago(1d);
let People = IdentityInfo
    | where isnotempty(AccountObjectId)
    | summarize arg_max(Timestamp, AccountName, AccountUpn, Department) by AccountObjectId
    | project AccountObjectId, AccountName = tolower(AccountName), AccountUpn, Department;
let Owners = DeviceLogonEvents
    | where Timestamp > ago(30d)
    | where ActionType == "LogonSuccess" and LogonType == "Interactive"
    | summarize Logons = count() by DeviceId, AccountName = tolower(AccountName)
    | summarize arg_max(Logons, AccountName) by DeviceId
    | join kind=inner People on AccountName
    | project DeviceId, AccountObjectId;
let Signins = materialize(
    EntraIdSignInEvents
    | where Timestamp > ago(30d)
    | where ErrorCode in (0, 500121) and isnotempty(AccountObjectId)
    | project Timestamp, ReportId, AccountObjectId, ErrorCode, Country, Application);
let NewCountry = Signins
    | where ErrorCode == 0 and isnotempty(Country)
    | summarize arg_min(Timestamp, ReportId) by AccountObjectId, Country
    | where Timestamp > Today
    | project Timestamp, ReportId, AccountObjectId, Signal = "New country";
let DeniedMfa = Signins
    | where ErrorCode == 500121 and Timestamp > Today
    | summarize Denied = count(), arg_max(Timestamp, ReportId) by AccountObjectId, Hour = bin(Timestamp, 1h)
    | where Denied >= 5
    | project Timestamp, ReportId, AccountObjectId, Signal = "MFA denied again and again";
let AppUse = Signins
    | where ErrorCode == 0
    | summarize arg_max(Timestamp, ReportId) by AccountObjectId, Application, IsToday = Timestamp > Today
    | lookup kind=inner People on AccountObjectId;
let RareApp = AppUse
    | where IsToday
    | lookup kind=inner (People | where isnotempty(Department) | summarize Members = count() by Department) on Department
    | lookup kind=leftouter (AppUse | where not(IsToday) | summarize Users = dcount(AccountObjectId) by Department, Application) on Department, Application
    | where Members >= 20 and (coalesce(Users, 0) + 1.0) / (Members + 1.0) < 0.05
    | project Timestamp, ReportId, AccountObjectId, Signal = "Rare app for the department";
let InboxRule = CloudAppEvents
    | where Timestamp > Today and ActionType == "New-InboxRule"
    | project Timestamp, ReportId, AccountObjectId, Signal = "New inbox rule";
let MailHours = materialize(
    CloudAppEvents
    | where Timestamp > ago(30d) and ActionType == "MailItemsAccessed" and isnotempty(AccountObjectId)
    | summarize Reads = count(), arg_max(Timestamp, ReportId) by AccountObjectId, Hour = bin(Timestamp, 1h));
let MailboxHour = MailHours
    | make-series Reads = sum(Reads) default = 0 on Hour from bin(ago(30d), 1h) to bin(now(), 1h) step 1h by AccountObjectId
    | extend Steady = series_multiply(2, series_pow(Reads, 0.5))
    | extend (Flag, Score, Baseline) = series_decompose_anomalies(Steady, 3, 168, "avg", 24)
    | mv-expand Hour to typeof(datetime), Reads to typeof(long), Flag to typeof(int), Baseline to typeof(real)
    | where Hour > Today and Flag == 1 and Reads - pow(max_of(Baseline, 0.0) / 2, 2) >= 10
    | project AccountObjectId, Hour
    | join kind=inner MailHours on AccountObjectId, Hour
    | project Timestamp, ReportId, AccountObjectId, Signal = "Unusual mailbox hour";
let Downloads = CloudAppEvents
    | where Timestamp > ago(30d) and ActionType == "FileDownloaded" and isnotempty(AccountObjectId)
    | summarize Files = count(), arg_max(Timestamp, ReportId) by AccountObjectId, DaysAgo = toint((now() - Timestamp) / 1d);
let Distances = Downloads
    | where DaysAgo > 0
    | lookup kind=inner (Downloads | where DaysAgo > 0 | summarize Typical = percentile(Files, 50) by AccountObjectId) on AccountObjectId;
let BulkDownload = Downloads
    | where DaysAgo == 0
    | lookup kind=leftouter (Distances | summarize Typical = take_any(Typical), Spread = percentile(abs(Files - Typical), 50) by AccountObjectId) on AccountObjectId
    | extend Over = Files - coalesce(Typical, 0)
    | where Over >= 50 and 0.6745 * Over / max_of(coalesce(Spread, 1), 1) > 3.5
    | project Timestamp, ReportId, AccountObjectId, Signal = "Bulk download";
let Processes = DeviceProcessEvents
    | where Timestamp > ago(7d) and ActionType == "ProcessCreated"
    | project Timestamp, ReportId, DeviceId, Parent = tolower(InitiatingProcessFileName), Child = tolower(FileName);
let RareProcess = Processes
    | where Timestamp > Today
    | join kind=leftanti (Processes | where Timestamp <= Today | summarize Devices = dcount(DeviceId) by Parent, Child | where Devices > 3) on Parent, Child
    | project Timestamp, ReportId = tostring(ReportId), DeviceId, Signal = "Rare process pair";
let Outbound = DeviceNetworkEvents
    | where Timestamp > Today and ActionType == "ConnectionSuccess" and RemoteIPType == "Public" and isnotempty(RemoteUrl)
    | project Timestamp, ReportId, DeviceId, RemoteUrl;
let Beacon = Outbound
    | join kind=leftsemi (Outbound | summarize Devices = dcount(DeviceId), Connections = count() by RemoteUrl | where Devices <= 3 and Connections >= 20) on RemoteUrl
    | order by DeviceId asc, RemoteUrl asc, Timestamp asc
    | extend Gap = iff(DeviceId == prev(DeviceId) and RemoteUrl == prev(RemoteUrl), (Timestamp - prev(Timestamp)) / 1s, real(null))
    | summarize Connections = count(), percentiles(Gap, 25, 50, 75), arg_max(Timestamp, ReportId) by DeviceId, RemoteUrl
    | where Connections >= 20 and percentile_Gap_50 > 0 and (percentile_Gap_75 - percentile_Gap_25) / percentile_Gap_50 < 0.35
    | project Timestamp, ReportId = tostring(ReportId), DeviceId, Signal = "Beacon to a rare host";
let FromDevices = union RareProcess, Beacon
    | lookup kind=inner Owners on DeviceId;
let Weights = datatable(Signal: string, Points: int) [
    "New country", 10,
    "New inbox rule", 10,
    "Rare process pair", 10,
    "Rare app for the department", 25,
    "Unusual mailbox hour", 25,
    "Bulk download", 25,
    "MFA denied again and again", 40,
    "Beacon to a rare host", 40];
union NewCountry, DeniedMfa, RareApp, InboxRule, MailboxHour, BulkDownload, FromDevices
| summarize arg_max(Timestamp, ReportId, DeviceId) by AccountObjectId, Signal
| lookup kind=inner Weights on Signal
| summarize Score = sum(Points), Why = make_set(Signal), arg_max(Timestamp, ReportId, DeviceId) by AccountObjectId
| where Score >= 40
| lookup kind=leftouter People on AccountObjectId
| project Timestamp, ReportId, AccountObjectId, AccountUpn, DeviceId, Score, Why
```

</details>

We ran this on the lab data with the clock set to midnight after a given day. The lab has only one month, so to fill 30 days we copied the first two weeks of November in front of it:

| Day scored | Rows | Result |
| --- | ---: | --- |
| 12 November | 0 | Misses hana.ellison, like the lab version |
| 16 November | 0 | Nothing planted that day |
| 18 November | 1 | Rosa, 135 |
| 23 November | 1 | Rosa, 65. The path signal isn't in this version |

**Those are four good days.** We then ran it for every day from 9 to 30 November. With the copied weeks and a cutoff of 30, it found Rosa on all 13 days from 18 November, and also flagged four harmless people: one on 11, two on 13 and one on 25 November. All four scored 35, from an unusual mailbox hour plus one weak signal. A cutoff of 40 removes them and keeps all of Rosa's days, so this version uses 40, even though it sits right on the strong weight.

**Without the copied weeks, it was much noisier.** At a cutoff of 30, the same 22 days gave 52 harmless results, 49 of them in the first five days, when there were only 9 to 13 days of history. Every one of them included the mailbox signal, which can't learn a weekly pattern from so little data. A cutoff of 40 still let two of them through, with 45 points. So leave the mailbox signal out until you have about three weeks of history.

What changed from the lab version:

- **The cutoff is 40, not 30,** because of the four harmless people above.
- **Accounts are matched on `AccountObjectId`,** because `AccountId` in `CloudAppEvents` isn't always a sign-in name. Device owners are matched through `AccountName` in `IdentityInfo`, so check that short names are unique if you have several domains.
- **Each signal keeps `Timestamp` and `ReportId` from a real event,** and the alert uses the latest one. `ReportId` is a number in the device tables and text in the others, so it's turned into text. We couldn't confirm how Defender treats that for device events, so check that your first alerts open on the right event.
- **Today isn't part of its own baseline.** Rare apps, rare processes and typical downloads are worked out from the days before. `join kind=leftanti` keeps the processes that have **no** match on the list of common ones. For the mailbox, the last argument, `24`, leaves the final 24 hours out when `series_decompose_anomalies()` learns the pattern. The price is that new software on every computer counts as rare on its first day. That's 10 points for everybody, so watch out for days when a lot of scores move together.
- **Two signals look at less data.** Rare processes use seven days. Beacons, including how rare the host is, use only the last one. Both tables are usually huge.
- **Two signals are missing.** `DnsEvents` only exists if you use the DNS connector in Microsoft Sentinel, so the random names signal is left out. Add the path signal from [module 12](/courses/advanced-kql/12-follow-the-path/#take-it-to-production) once you know that it's quiet by itself.
- **Devices without a known owner are dropped,** and that includes most servers. Run a second score by `DeviceId` for those.

### Plan the rollout

1. **Run each signal alone for a week or two** and count how many accounts it hits a day. If a table is missing, take its block out. A query that names a table you don't have won't run.
2. **Set the weights from those counts,** not from ours.
3. **Run the whole query by hand every day** and read the top ten. Fix the reasons that are wrong.
4. **Then save it as a custom detection that runs every 24 hours** ([why, and how to deal with late data](/courses/advanced-kql/01-toscalar-and-materialize/#take-it-to-production)). If you want that overlap here, `Today`, `DaysAgo == 0` and the last `24` in the mailbox signal have to change together, and the score then adds up two days.
5. **Keep the strong signals as fast rules of their own.** A daily score is too slow for an attacker who has just beaten MFA.

If the query is too heavy for your company, split it. Advanced hunting stops a query after 10 minutes. Save each signal as its own low severity custom detection on whatever schedule it needs, then build the score from the `AlertEvidence` table, which has the alert title, `AccountObjectId` and `DeviceId`. You pay for it with a lot of low severity alerts, and a rule can create at most 150 alerts each time it runs, so only do this with signals that are already fairly quiet.

## Your turn

Use the query as it was at the end of step 3. Make one change at a time, and guess the result before you run it.

1. Somebody on your team says that a new country is serious and should be worth 40 points. What happens to the number of rows at a cutoff of 30?
2. Put it back. Now the attacker is smarter and the beacon is never detected. Remove the line for `Beacon to a rare host` from `Weights`. Which of Rosa's days do you still catch?

<details>
<summary>Show the answer</summary>

**1.** The list goes from 15 rows to 1,285. All 1,270 new rows are harmless, and Rosa gains nothing, because 18 November was already at the top. One weight undid all the work. Before you raise a weight, look at how often the signal fires.

**2.** You still catch five of Rosa's 13 days:

| Day | Score with the beacon | Score without it |
| --- | ---: | ---: |
| 18 Nov | 135 | 95 |
| 19, 20 and 21 Nov | 90 | 50 |
| 22 Nov | 65 | 25 |
| 23 Nov | 105 | 65 |
| 25 Nov | 50 | 10 |
| 24 and 26 to 30 Nov | 40 | 0 |

The attack is still at the top of the list on the day it starts, because it left traces in several places. And look at 19 to 21 November: two medium signals, no strong one, and still 50 points. Here, adding things up finds days that none of the strong signals would. That's the best argument for a score: the attacker has to hide from all of your signals, and you only need a few of them to work.

The second half of the attack disappears, though. From 24 November on, the beacon was the only thing you had. If you'd seen one quiet day and closed the case, the attacker would still be on that laptop.

</details>

## Read more

- [union](https://learn.microsoft.com/kusto/query/union-operator), [lookup](https://learn.microsoft.com/kusto/query/lookup-operator), [leftsemi join](https://learn.microsoft.com/kusto/query/join-leftsemi) and [make_set()](https://learn.microsoft.com/kusto/query/make-set-aggregation-function) on Microsoft Learn
- [Create custom detection rules](https://learn.microsoft.com/defender-xdr/custom-detection-rules), for schedules, lookback and the limit of 150 alerts
- [IdentityInfo](https://learn.microsoft.com/defender-xdr/advanced-hunting-identityinfo-table) and [AlertEvidence](https://learn.microsoft.com/defender-xdr/advanced-hunting-alertevidence-table) in advanced hunting
- [UEBA in Microsoft Sentinel](https://learn.microsoft.com/azure/sentinel/identify-threats-with-entity-behavior-analytics), including how its two scores work

---

This page and its files are on [GitHub](https://github.com/AttacktheSOC/advanced-kql-for-security/tree/main/lessons/13-capstone-risk-score).
