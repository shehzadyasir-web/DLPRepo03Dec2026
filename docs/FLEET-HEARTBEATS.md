# Silent endpoint alerts

On each maintenance run, the server checks every active device against the five-minute heartbeat threshold. Opening the Agents view also runs this check. For unattended detection, schedule the existing `python -m dlp.cli maintenance` command against the deployment database. An outage becomes visible on the first check after the threshold, so include the maintenance interval in the expected alert delay.

The Health view shows the coverage gap with the host and last heartbeat. Repeated checks keep one open gap per device. A returning heartbeat closes it. The inventory API still lists up to 5,000 devices and its summary describes those displayed records. Health shows the latest 100 gaps.

Deploy the server through the existing release process. No database migration is required. To roll back, restore the prior server build. Recorded gaps remain available, and the previous checker resumes its 5,000-record limit.
