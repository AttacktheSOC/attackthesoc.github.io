+++
title = "Module 12: Follow the path with make-graph and graph-match"
description = "Turn logons into a graph and follow an attacker from a laptop to a domain controller."
weight = 120
tags = ["KQL", "Advanced KQL"]
authors = ["Dylan Tenebruso"]
showTableOfContents = true
showDate = false
invertPagination = true
summary = "Turn logons into a graph and follow an attacker from a laptop to a domain controller."
draft = false
+++

- **You'll find:** an attacker moving from a laptop to a domain controller, one ordinary-looking logon at a time.
- **Functions:** `make-graph`, `graph-match`, `graph-shortest-paths`, `map()`
- **Table:** `DeviceLogonEvents`
- **Before you start:** [set up your lab](/courses/advanced-kql/setup/). [Module 4](/courses/advanced-kql/04-rare-and-first-seen/) explains the first-seen idea that this module leans on.

## The situation

Rosa's laptop has been calling home since 18 November. Sooner or later, the attacker will want something better than a laptop in Finance. How would you see them move?

The usual rule looks for one device that logs on to a lot of others:

```SQL
DeviceLogonEvents
| where ActionType == "LogonSuccess" and isnotempty(RemoteDeviceName)
| summarize Targets = dcount(DeviceName) by RemoteDeviceName, Day = bin(Timestamp, 1d)
| where Targets >= 10
| summarize Alerts = count(), Devices = dcount(RemoteDeviceName), MostTargets = max(Targets)
```

| Alerts | Devices | MostTargets |
| ---: | ---: | ---: |
| 1,045 | 54 | 33 |

`RemoteDeviceName` is where the logon came from, and `DeviceName` is where it landed. You got 1,045 alerts for 54 devices, and every one of them belongs to someone in IT. Logging on to servers is their job.

The attacker isn't on the list. On 23 November they moved through four servers, and no machine they used that day logged on to more than six others. Five of Rosa's six were servers that the laptop visits all the time.

Each logon looks fine by itself. **The attack is in how the logons connect:** the server that was the target of one logon is the source of the next. So you need a query that follows connections.

You could join the table to itself. One join gives you two hops. Three hops takes another join, four hops takes another, and you have to decide how many before you know the answer. Attackers don't tell you in advance.

## When to use it

| Reach for | When | Security example |
| --- | --- | --- |
| `graph-match` with a fixed pattern | You know the exact shape you're looking for | A user added to a group that has rights on a server |
| `graph-match` with `*1..5` | You know the kind of connection, but not how many there are | Lateral movement, nested groups, long process trees |
| `graph-shortest-paths` | You have a start and an end, and want the quickest way between them | "Could this laptop have reached that database?" |

### When not to use it

- **There's only one hop.** "Who logged on to this server?" is a `where`. "Which devices never logged on to it before?" is a first-seen query, which is [module 4](/courses/advanced-kql/04-rare-and-first-seen/).
- **You always need exactly two steps.** One `join` is easier to read.
- **The order of events is the story, on one account or device.** Use `scan`, which is [module 9](/courses/advanced-kql/09-order-and-timing/).
- **You haven't filtered yet.** `make-graph` builds the graph in memory, and Microsoft's advice is to filter, drop columns and summarize first.

## How it works

A graph is made of **nodes** and **edges**. Here, a node is a device and an edge is a logon from one device to another. You already have the edges, because every remote logon in the table is one.

`make-graph` turns those rows into a graph. `graph-match` then searches it for a shape that you draw with text:

| You write | It means |
| --- | --- |
| `(a)-[h]->(b)` | Device `a` logged on to device `b`. The details of that logon are in `h` |
| `(a)-[h1]->(b)-[h2]->(c)` | Exactly two hops |
| `(a)-[h*2..5]->(b)` | Any path of two to five hops |

This is what's hiding in the data, with times in UTC:

{{< mermaid >}}
flowchart LR
    W["wks-0417<br/>Rosa's laptop"] -->|"09:12 rosa.larson"| F["srv-file03"]
    F -->|"09:31 svc-backup"| A["srv-app07"]
    A -->|"09:58 svc-backup"| S["srv-sql11"]
    A -->|"10:26 svc-backup"| D["srv-dc01<br/>domain controller"]
{{< /mermaid >}}

It's four logons in 74 minutes, with a change of account after the first one. Next, get a query to draw that for you.

## Build it step by step

### Step 1: Try the join first

Before you connect anything, cut the noise: only keep pairs of devices that had never logged on to each other before. `arg_min(Timestamp, AccountName)` finds the first logon for each pair and the account that made it. `materialize()` keeps the result, because the join reads it twice ([module 1](/courses/advanced-kql/01-toscalar-and-materialize/) explains it).

```SQL
let NewPairs = materialize(
    DeviceLogonEvents
    | where ActionType == "LogonSuccess" and isnotempty(RemoteDeviceName)
    | summarize arg_min(Timestamp, AccountName) by Source = RemoteDeviceName, Target = DeviceName
    | where Timestamp between (datetime(2026-11-23) .. 1d));
NewPairs
| join kind=inner (NewPairs | project Middle = Source, End = Target, SecondLogon = Timestamp) on $left.Target == $right.Middle
| where SecondLogon > Timestamp
| project Source, Middle, End, FirstLogon = Timestamp, SecondLogon
| order by FirstLogon asc, SecondLogon asc
```

| Source | Middle | End | FirstLogon | SecondLogon |
| --- | --- | --- | --- | --- |
| wks-0601 | srv-app07 | srv-sql11 | 06:27 | 09:58 |
| wks-0601 | srv-app07 | srv-dc01 | 06:27 | 10:26 |
| wks-0417 | srv-file03 | srv-app07 | 09:12 | 09:31 |
| wks-0220 | srv-app07 | srv-sql11 | 09:20 | 09:58 |
| wks-0220 | srv-app07 | srv-dc01 | 09:20 | 10:26 |
| srv-file03 | srv-app07 | srv-sql11 | 09:31 | 09:58 |
| srv-file03 | srv-app07 | srv-dc01 | 09:31 | 10:26 |

The tables in this module leave `.contoso.com` off the device names to save space.

Seven rows, and it isn't clear what you're looking at. The attacker's path is cut into two-hop pieces, and Rosa's laptop never appears on the same row as the domain controller. Two other laptops have joined the party as well.

### Step 2: Let the graph count the hops

Keep `NewPairs` as it is and swap the join for a graph:

```SQL
let NewPairs = DeviceLogonEvents
    | where ActionType == "LogonSuccess" and isnotempty(RemoteDeviceName)
    | summarize arg_min(Timestamp, AccountName) by Source = RemoteDeviceName, Target = DeviceName
    | where Timestamp between (datetime(2026-11-23) .. 1d);
NewPairs
| make-graph Source --> Target with_node_id = Device
| graph-match cycles = none (a)-[h*2..5]->(b)
    project Start = a.Device, Path = strcat_array(map(h, Target), " > "), Times = map(h, Timestamp), Hops = array_length(map(h, Target))
| where tostring(Times) == tostring(array_sort_asc(Times))
| project Start, Path, Hops
| order by Hops desc, Start asc
```

| Start | Path | Hops |
| --- | --- | ---: |
| wks-0417 | srv-file03 > srv-app07 > srv-dc01 | 3 |
| wks-0417 | srv-file03 > srv-app07 > srv-sql11 | 3 |
| srv-file03 | srv-app07 > srv-dc01 | 2 |
| srv-file03 | srv-app07 > srv-sql11 | 2 |
| wks-0220 | srv-app07 > srv-dc01 | 2 |
| wks-0220 | srv-app07 > srv-sql11 | 2 |
| wks-0417 | srv-file03 > srv-app07 | 2 |
| wks-0601 | srv-app07 > srv-dc01 | 2 |
| wks-0601 | srv-app07 > srv-sql11 | 2 |

The top two rows are the whole attack, from the laptop to the end. Here's what each part does:

- **`with_node_id = Device`** gives each node a property with its name, so that you can write `a.Device`.
- **`h*2..5`** matches any path of two to five logons. You didn't have to know that the answer was three.
- **`map(h, Target)`** is needed because `h` now stands for several logons. It collects one value from each into a list.
- **`cycles = none`** ignores paths that come back to a device they already visited. The default, `unique_edges`, allows them as long as no logon is used twice.
- **The `where` line keeps paths that go forward in time.** The graph only knows that the logons connect. Without this line, it would happily leave a server at 09:00 that nobody reached until noon. A list of times is in order if sorting it changes nothing.

### Step 3: See what the first-seen filter did

You could skip the filter and give the graph every logon of the day. Compare the two:

| What becomes an edge on 23 November | Device pairs | Paths in time order | Starting devices |
| --- | ---: | ---: | ---: |
| Every pair that logged on that day | 5,332 | 174 | 64 |
| Only pairs that had never been seen before | 207 | 9 | 4 |

In a graph, the number of paths can grow much faster than the number of edges, so noise costs you twice: once in alerts and once in memory.

### Step 4: Ask for a path that's long and quick

Look at `wks-0220` and `wks-0601` again. They belong to two people in IT, who logged on to `srv-app07` that morning before the attacker left it. The graph can't tell that they have nothing to do with it. **A path shows what could have happened, not who did it.**

Two extra conditions deal with them. Ask for at least three hops, and ask for the whole trip to fit in a few hours. `Times[0]` is the first logon in the list and `Times[-1]` is the last. Then report each starting device once:

```SQL
let NewPairs = DeviceLogonEvents
    | where ActionType == "LogonSuccess" and isnotempty(RemoteDeviceName)
    | summarize arg_min(Timestamp, AccountName) by Source = RemoteDeviceName, Target = DeviceName
    | where Timestamp >= datetime(2026-11-08);
NewPairs
| make-graph Source --> Target with_node_id = Device
| graph-match cycles = none (a)-[h*3..5]->(b)
    project Start = a.Device, End = b.Device, Path = strcat_array(map(h, Target), " > "), Accounts = map(h, AccountName), Times = map(h, Timestamp)
| where tostring(Times) == tostring(array_sort_asc(Times))
| extend FirstLogon = todatetime(Times[0]), LastLogon = todatetime(Times[-1])
| where LastLogon - FirstLogon < 4h
| summarize FirstLogon = min(FirstLogon), LastLogon = max(LastLogon), Paths = make_set(Path), Accounts = make_set(Accounts) by Start
```

| Start | FirstLogon | LastLogon | Paths | Accounts |
| --- | --- | --- | --- | --- |
| wks-0417 | 23 Nov 09:12 | 23 Nov 10:26 | srv-file03 > srv-app07 > srv-sql11, srv-file03 > srv-app07 > srv-dc01 | rosa.larson, svc-backup |

That run covers 8 to 30 November, not just the day of the attack. The first week only teaches the query which pairs are normal. One device comes back, and it's the right one.

{{< alert "lightbulb" >}}
The lab is kinder than your network. Here, the attacker's three logons are the only ones all month that start from a server, so `where RemoteDeviceName startswith "srv-"` finds them with no graph at all. All four attacker logons also use NTLM, while everyone else's remote logons use Kerberos. If a check that simple works for you, use it. In most networks, servers log on to servers all day, and that's when you need the path.
{{< /alert >}}

<details>
<summary>Going further: how far could they have gone?</summary>

The four steps find what happened. During an incident, you also want to know what **could** happen next. That needs a different graph, with two kinds of nodes:

- An account points to each device it **has logged on to**.
- A device points to each account that **had an interactive or Remote Desktop session on it**. Microsoft's guidance says that those logons leave reusable credentials on the device, and that network logons usually don't.

Follow the two in turn and you're thinking like an attacker: I'm on this device, so I can steal that account, so I can reach those devices.

```SQL
let Logons = materialize(
    DeviceLogonEvents
    | where Timestamp < datetime(2026-11-23) and ActionType == "LogonSuccess"
    | distinct AccountName, DeviceName, LogonType);
let CanReach = Logons | distinct Source = AccountName, Target = DeviceName;
let LeftBehind = Logons | where LogonType in ("Interactive", "RemoteInteractive") | distinct Source = DeviceName, Target = AccountName;
union CanReach, LeftBehind
| make-graph Source --> Target with_node_id = Name
| graph-shortest-paths output = all (a)-[h*1..8]->(b)
    where a.Name == "wks-0417.contoso.com" and b.Name == "srv-sql11.contoso.com"
    project Steps = map(h, Target)
| extend FirstServer = tostring(Steps[1]), StolenAccount = tostring(Steps[2])
| summarize Paths = count(), Accounts = dcount(StolenAccount), Examples = make_set(StolenAccount, 3) by FirstServer
| order by Accounts desc
```

| FirstServer | Paths | Accounts | Examples |
| --- | ---: | ---: | --- |
| srv-app82 | 31 | 31 | felix.archer, jade.keller, ava.vargas |
| srv-file10 | 28 | 28 | elena.gupta, elena.emerson, ivan.patel |
| srv-app83 | 28 | 28 | ivan.keller, ivan.patel, elena.emerson |
| srv-file11 | 24 | 24 | jonas.morgan, felix.nash, wendy.ramsey |
| srv-file12 | 21 | 21 | omar.abbott, lena.mercer, rosa.jensen |

The night before the attack, Rosa's laptop was two stolen accounts away from the database server: Rosa's own, and then one belonging to someone in IT who had used Remote Desktop on a server that Rosa can reach. Any account counted in that table would do. `graph-shortest-paths` returns one shortest path for each start and end by default, and `output = all` returns every path that ties for shortest.

The attacker went a different way, with `svc-backup`, an account that doesn't appear in the logon data before 23 November. So this isn't a prediction. It's a list of what to protect, and the fix is to stop IT accounts from leaving sessions on shared servers.

</details>

## Tune it

- **Hops.** Three is a good minimum for an alert. Two-hop paths make a decent hunt, but expect innocent bystanders. Keep the maximum low, because every extra hop gives the graph more to search.
- **Time.** Four hours fits this attacker. A patient one spreads the hops over days, so run a weekly hunt with a longer limit. It has a price. In the lab, a limit of 24 hours still returns one starting device, but seven days returns five, and four of them are bystanders.
- **Busy servers.** Jump hosts, vulnerability scanners and deployment servers create new pairs all the time. Drop the ones you know from `NewPairs` as a **source**, and watch them with their own rule. A jump host is also a great place for an attacker to sit.
- **Reused pairs.** The first-seen filter can't see an attacker who only follows connections that already exist. That's the main thing this query misses.
- **First logon only.** `arg_min` keeps one logon for each pair. If a pair is first used at 08:00 for a good reason and again at 10:00 by the attacker, the path is built with 08:00 and may fail the time check.

## Take it to production

`DeviceLogonEvents` is in advanced hunting if you use Microsoft Defender for Endpoint.

```SQL
let NewPairs = DeviceLogonEvents
    | where Timestamp > ago(30d)
    | where ActionType == "LogonSuccess" and isnotempty(RemoteDeviceName)
    | extend Source = tolower(tostring(split(RemoteDeviceName, ".")[0])), Target = tolower(tostring(split(DeviceName, ".")[0]))
    | where Source != Target
    | summarize arg_min(Timestamp, ReportId, DeviceId, AccountName) by Source, Target
    | where Timestamp > ago(1d);
NewPairs
| make-graph Source --> Target with_node_id = Device
| graph-match cycles = none (a)-[h*3..5]->(b)
    project Start = a.Device, Path = strcat_array(map(h, Target), " > "), Accounts = map(h, AccountName), Times = map(h, Timestamp), ReportIds = map(h, ReportId), DeviceIds = map(h, DeviceId)
| where tostring(Times) == tostring(array_sort_asc(Times))
| extend Timestamp = todatetime(Times[-1]), ReportId = tolong(ReportIds[-1]), DeviceId = tostring(DeviceIds[-1])
| where Timestamp - todatetime(Times[0]) < 4h
| summarize arg_max(Timestamp, ReportId, DeviceId), Paths = make_set(Path, 20), Accounts = make_set(Accounts, 20) by Start
```

What changed from the lab version:

- **Names are cut to the part before the first dot.** Microsoft says that `RemoteDeviceName` can be a full name, a NetBIOS name or a host name without the domain. If the two ends of a connection are spelled differently, the path breaks without any error. If you have several domains, check that short names don't repeat.
- **`Timestamp`, `ReportId` and `DeviceId` come from the last logon in the path,** so the alert opens on the newest device. `Start` tells you where to look first.
- **Only pairs first seen in the last day become edges.** The other 29 days decide what counts as new.

Know these limits before you rely on it:

- **Schedule it every 24 hours** ([why](/courses/advanced-kql/01-toscalar-and-materialize/#take-it-to-production)).
- **A path that crosses the edge of the one-day window gets cut.** A logon that arrives late can break a path in the same way. Change `ago(1d)` to `ago(2d)` if that worries you ([module 1](/courses/advanced-kql/01-toscalar-and-materialize/#take-it-to-production) explains the overlap).
- **Every hop needs to be logged.** One server without Defender for Endpoint, or one logon with an empty `RemoteDeviceName`, breaks the path. Count how many of your logons have an empty name before you trust a quiet week.
- **Test the size first.** Run `NewPairs | count` on its own. If you get tens of thousands of rows, deal with the busy servers before you build the graph.

## Your turn

Your incident lead sees the results from step 2 and asks whether the owners of `wks-0220` and `wks-0601` are involved.

1. For each of the two devices, find out who logged on to `srv-app07`, when, how, and with which protocol. Compare that with the logon from `srv-file03`. The attacker's next hop, from `srv-app07` to `srv-sql11`, was at 09:58:51 UTC, so only look at logons up to then.
2. Which logon brought `svc-backup` to `srv-app07`? What does that tell you about the two people in IT?

<details>
<summary>Show the answer</summary>

```SQL
DeviceLogonEvents
| where Timestamp between (datetime(2026-11-23) .. datetime(2026-11-23 09:58:52)) and ActionType == "LogonSuccess"
| where DeviceName == "srv-app07.contoso.com" and RemoteDeviceName in ("wks-0220.contoso.com", "wks-0601.contoso.com", "srv-file03.contoso.com")
| project Timestamp, RemoteDeviceName, AccountName, LogonType, Protocol
| order by Timestamp asc
```

| Timestamp | RemoteDeviceName | AccountName | LogonType | Protocol |
| --- | --- | --- | --- | --- |
| 23 Nov 06:27 | wks-0601 | ben.sato | RemoteInteractive | Kerberos |
| 23 Nov 09:20 | wks-0220 | uma.patel | RemoteInteractive | Kerberos |
| 23 Nov 09:31 | srv-file03 | svc-backup | RemoteInteractive | NTLM |

The query stops at 09:58:52, one second after the attacker's next hop. Anybody who logged on later can't have led to that hop.

`svc-backup` arrived on `srv-app07` from `srv-file03` at 09:31, and the next two hops used that same account. Uma and Ben used their own accounts from their own laptops, over Kerberos like everyone else. Neither of them brought `svc-backup` there, so the logs give you no reason to connect them to the attack.

They still matter. They had Remote Desktop sessions on a server that the attacker controlled soon afterward, so treat both accounts as exposed and reset them. The graph was wrong about who did it, and it still handed you two people to protect.

</details>

## Read more

- [make-graph](https://learn.microsoft.com/kusto/query/make-graph-operator), [graph-match](https://learn.microsoft.com/kusto/query/graph-match-operator), [graph-shortest-paths](https://learn.microsoft.com/kusto/query/graph-shortest-paths-operator) and [map()](https://learn.microsoft.com/kusto/query/map-graph-function) on Microsoft Learn
- [Best practices for graph semantics](https://learn.microsoft.com/kusto/query/graph-best-practices)
- [Administrative tools and logon types](https://learn.microsoft.com/windows-server/identity/securing-privileged-access/reference-tools-logon-types), which lists what leaves credentials behind
- [DeviceLogonEvents](https://learn.microsoft.com/defender-xdr/advanced-hunting-devicelogonevents-table) and [custom detection rules](https://learn.microsoft.com/defender-xdr/custom-detection-rules)

---

This page and its files are on [GitHub](https://github.com/AttacktheSOC/advanced-kql-for-security/tree/main/lessons/12-follow-the-path).
