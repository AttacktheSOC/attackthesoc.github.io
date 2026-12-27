+++
title = "Set up your lab"
description = "Create a free Azure Data Explorer cluster and fill it with 26 million rows of realistic security logs."
weight = 1
tags = ["KQL", "Advanced KQL"]
authors = ["Dylan Tenebruso"]
showTableOfContents = true
showDate = false
invertPagination = true
summary = "Create a free Azure Data Explorer cluster and fill it with 26 million rows of realistic security logs."
draft = false
+++

You need a browser and a Microsoft account. You don't need an Azure subscription or a credit card.

You'll create a free Azure Data Explorer cluster, then run three files in it. The second file makes the data inside your own cluster, so there is nothing to download.

## 1. Create your free cluster

1. Go to [aka.ms/kustofree](https://aka.ms/kustofree) and sign in with any Microsoft account.
2. Select **Create cluster**.
3. Give the cluster and the database any names you like, pick the location closest to you, accept the terms and select **Create**. It usually takes a few minutes.
4. When it's ready, open the **Query** page and select your new database on the left. Everything you run goes to the database that is selected there.

Microsoft lets each person have one free cluster, for one year, and may renew it. [Microsoft's free cluster page](https://learn.microsoft.com/azure/data-explorer/start-for-free) has the terms.

## 2. Raise the time limit

The data load is one long command. Select the **Settings** icon, then **Connection**, and move **Admin command timeout** to its highest value.

## 3. Create the tables

1. Open [01-create-tables.kql](https://github.com/AttacktheSOC/advanced-kql-for-security/blob/main/setup/01-create-tables.kql), copy the whole file and paste it into an empty query tab.
2. Press **Ctrl+A** to select all of it, then select **Run**.

This creates eight empty tables.

## 4. Create the data

1. Open [02-load-data.kql](https://github.com/AttacktheSOC/advanced-kql-for-security/blob/main/setup/02-load-data.kql), copy the whole file and paste it into another empty tab. Don't read it too closely, because it contains the planted attacks.
2. Press **Ctrl+A**, then select **Run**.

This took about three and a half minutes in our test on a four-core machine, and a free cluster may be slower. If it stops or times out, run the whole file again. It skips every batch that already loaded, so you can't end up with duplicates.

## 5. Check the data

Run [03-check-data.kql](https://github.com/AttacktheSOC/advanced-kql-for-security/blob/main/setup/03-check-data.kql) the same way. Every row should say `OK`.

## What you just built

Contoso is a made-up company with 1,000 employees in Denver, London and Singapore, and 1,200 devices. You have its logs for the 30 days of November 2026, in UTC.

| Table | Rows | What it holds |
| --- | ---: | --- |
| `DeviceNetworkEvents` | 12.2 million | Network connections from laptops and servers |
| `DeviceProcessEvents` | 6.0 million | Processes that started |
| `DnsEvents` | 3.0 million | DNS lookups |
| `CloudAppEvents` | 2.0 million | Exchange, SharePoint, OneDrive and Teams activity |
| `SigninLogs` | 1.5 million | Microsoft Entra ID sign-ins |
| `DeviceLogonEvents` | 1.0 million | Logons to devices |
| `AuditLogs` | 100,000 | Microsoft Entra ID changes |
| `IdentityInfo` | 1,002 | Who everyone is, and their department and city |

The table and column names match the ones you use at work. Columns that no lesson needs are left out.

**Size:** the data is about 6.5 GB before compression and 1.3 GB after. Microsoft puts the free cluster's limit at about 100 GB before compression, so you have plenty of room to play.

**What's fake:** all of it. The people, domains and IP addresses are made up. External domains end in `.example`, and the IP addresses come from ranges set aside for testing and documentation, so none of them belong to a real organization.

**What's hidden in it:** a few attacks, and for most of them something harmless that looks just as suspicious. Finding out which is which is the point.

## Use the lab's clock

The data always covers 1 to 30 November 2026, so `ago(7d)` won't work here. The lessons use fixed dates. Each lesson shows the version with `ago()` for your real environment.

## Start again

To wipe the data and reload it, run these commands one at a time, then go back to step 3.

```SQL
.drop tables (SigninLogs, AuditLogs, IdentityInfo, CloudAppEvents, DeviceProcessEvents, DeviceNetworkEvents, DeviceLogonEvents, DnsEvents, LabUsers, LabDevices, LabSlots) ifexists
```

---

This page and its files are on [GitHub](https://github.com/AttacktheSOC/advanced-kql-for-security/tree/main/setup).
