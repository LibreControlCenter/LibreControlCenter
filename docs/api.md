# The API

Everything the page does goes through it, and a program may do the same. What
there is, with every field and the right it needs, is described by the
controller itself: `GET /api/openapi.json` (OpenAPI 3.1).

It belongs to the version it came with. What changes in it from one release to
the next is in `CHANGELOG.md`.

## A token

Make an account for the program that has only the rights it needs, sign in as it
once, and make a token:

```
A=https://lcc.example.com
S=$(curl -s $A/api/login -H 'content-type: application/json' \
      -d '{"name": "watcher", "password": "…"}' | jq -r .token)
curl -s $A/api/tokens -H "authorization: Bearer $S" \
      -H 'content-type: application/json' -d '{"label": "monitoring", "days": 365}'
```

The answer holds the token once. It goes into the `Authorization` header of each
call, ends after `days` (0: never) and with the account, and can be ended by
itself (`DELETE /api/tokens/{id}`). On a controller without accounts the token of
`--token-file` does the same.

## Reading and changing

```
curl -s $A/api/sites/office -H "authorization: Bearer $T"          # the whole site
curl -s $A/api/sites/office/live -H "authorization: Bearer $T"     # what goes on right now
curl -s $A/api/sites/office/changes -H "authorization: Bearer $T" \
     -H 'content-type: application/json' -d '{
  "message": "A printer",
  "ops": [{"op": "put", "collection": "clients", "key": "printer",
           "value": {"mac": "02:00:00:00:00:42", "network": "lan", "host": 42}}]}'
```

The operations are `put`, `delete` and `move` for one of a collection, and
`section` for a section as a whole. All of one call are made or none, as one
commit under the name of the account. Passwords appear as `{"$secret": "name"}`
and are written with `PUT /api/sites/{site}/secrets/{name}`.

Nothing reaches a device until somebody applies it. `POST /api/sites/{site}/plan`
says what an apply would change, `POST /api/sites/{site}/apply` does it. Both
answer at once with a job; ask `GET /api/jobs/{id}?log=1` until its `state` is no
longer `running`. An apply that breaks the network goes back by itself, and its
job is `failed`.

## Answers

| | |
|---|---|
| 401 | no token, or one that has ended |
| 403 | the account may not do this; it is in the record |
| 404 | there is no such thing, or the account may not see the site |
| 409 | something else is at work, or somebody changed it meanwhile |
| 422 | it makes no sense; `detail` says what |
