Keep’s Go SDK and CLI connect the author’s small fleet of services to a shared server. The SDK periodically reports each deployment’s health and running revision, renews secret leases in the background, and can upload snapshots of live SQLite databases.

Deployment scripts can use the CLI to launch a process with leased secrets in its environment or record which revision their service should be running. The operator can then compare that revision with the one each deployment reports.
