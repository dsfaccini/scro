- C-machine-names [vault] The vault page's Machines tab lists machines, where agents work, each with a machine token (the capability token); its Cloud jobs lists JWT trusts. "Agent" names who works there. Wire names such as `agent_id`, `token.*` and `jwt_trust.*` stay. — One machine runs many agents, so a person must never read a machine's name as an agent's.

Picked by the product owner on 2026-12-10. The tab Tokens becomes Machines; an entry is a machine, by its machine name (`agent_id`); the secret it holds is its machine token, a word the page rarely shows, since the person copies a setup line. A JWT trust is a cloud job, named by its `id`, the Job name.

On the page, Add and New token like this replace Mint and Mint again like this; Revoke stays. The code's identifiers, the action kinds, the API's fields, `--agent` and `--for` keep their names.
