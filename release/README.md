# release/

`AGENT_COMMIT` names the commit stamped into the agent binaries (`server.Commit`, the manifest's `commit`).
It exists so that a commit that does not touch `agent/` (documentation, backend, frontend) builds the SAME
agent binaries as before: same version, same commit stamp, same bytes. Without it every commit would stamp
itself and change every agent hash, and a running fleet would be offered a "new" artifact for nothing.

Rules, enforced by the image workflow:

* the commit must exist, and its `agent/` tree must equal the `agent/` tree being built (a stamp that
  does not describe the source is refused);
* when `agent/` changes, set this file to the commit that carries that change (the commit before the
  one that edits this file is fine: the tree check is what matters, not the position).

A tag build or a branch without this file stamps the build commit as before.
