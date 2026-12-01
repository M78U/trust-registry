# Registry data

[Discovery inventory](discovery/README.md) contains public CA originals and source-rule records for signing research; it does not establish trust. It is a separate namespace from the legacy local Store (certificates/ and provenance/), which remains unchanged and has no committed legacy records or authorized trust anchors. Do not import public discovery data into a strict authorized release automatically. Use a separate private directory for candidate experiments. Commit only redistributable public CA originals with traceable source basis; no leafs, keys or documents.
