# Net-monit V14.0 — Alerts & escalation: how to set it up (plain steps)

Open **Devices**, find the device, press **🔔 Alerts**. (From the dashboard device window the same screen opens through the Notify link.)

## Part 1 — Who gets told, and when (default for the whole device)
1. Tick **Alerts are ON for this device** (untick = silence everything for it).
2. **First alert**: choose **at once**, or **only if the problem lasts** a time you set (e.g. 1 minute). The second choice ignores short blips.
3. **Notify first** (step 1): type an e-mail and press **Enter**; a grey chip appears. Do the same for **SMS** and **Voice call** (phone numbers like `+971 50 123 4567`). Leave e-mail empty to use the device's old list / the global admins.
4. Need escalation? Press **+ Add escalation step**: *"Escalate if still not fixed after 10 minutes"* and give that step its own people (boss, manager, on-call phone). You can have up to 2 escalation steps. Times count from the moment the problem starts and must go up (step 2 later than step 1, step 3 later than step 2).
5. Read the blue line **How it will alert** — it must say what you mean.

Global admins are always copied on alerts (Settings → E-mail), and that is unchanged.

## Part 2 — Per metric (only the metrics this device really reports)
Each row: **Alert** tick (off = this metric never alerts), **Warning** and **Critical** values (grey number = the value it inherits; type only to change it), and **Escalation**:
- **Device default** → follows Part 1.
- **Customize** → this metric gets its own steps, recipients, "at once / only if it lasts", and **Remind again every N minutes while still bad** (blank = Settings default, 0 = never). Example: CPU → NOC at once + SMS after 5 min; Disk → storage team after 10 min only.
- **Use device default** puts it back.
- Rows without numbers (Device unreachable, watched Windows service stopped, watched task failed): the **Alert** tick switches that alert on/off; **Customize** gives it its own people and timing.

## Save
Press **Save**. Red text at the bottom explains what to fix (step times out of order, an escalation step with nobody, a wrong e-mail/phone, a threshold outside its range). Text you typed but did not confirm with Enter is added automatically when you press Save. **Cancel** asks before throwing away changes.

## Good to know
- A short problem that fixes itself before the first-alert time sends nothing (and no "recovered" mail).
- **E-mail** is cumulative: step 2's e-mail goes to the step-1 people (To) and also copies the step-2 people; step 3 adds the step-3 people. **SMS and voice calls are not cumulative**: they go only to the numbers of the step that is firing now. Put a person in every step you want them called in.
- Settings → Thresholds still sets the global / per-type values; this window overrides them for one device.
