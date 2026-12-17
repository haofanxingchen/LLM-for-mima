---
name: context-librarian
description: Navigate the unified context filesystem and PDF knowledge library using L0/L1/L2 progressive loading, page citations and approved-card approval workflows.
roles: lead, coordinator, researcher, steward
allowed-tools: context_ls, context_tree, context_read, context_find, search_library_paper, read_library_paper, list_knowledge_cards, get_knowledge_card, post_board, finish
tags: [context-fs, literature, L0, L1, L2, citations]
---

# Context librarian playbook

1. **Locate before reading**: use `context_find` or `context_tree` to find candidate `symagent://` paths; read L0 abstracts first, then L1 overviews, then L2 details only when needed.
2. **Cite provenance**: quote exact `symagent://...` paths, PDF page numbers, experiment ids or evidence hashes; do not invent papers/attacks.
3. **Literature cards**: only `approved` knowledge cards are ready for planning; `pending` cards are drafts; `revoked` cards must not be used and their dependents are `needs_recheck`.
4. **Keep context small**: prefer tiered reads and targeted page ranges over dumping full documents/records into the conversation.
5. Record retrieval traces automatically; report gaps as `待补录/待核验` instead of guessing.
