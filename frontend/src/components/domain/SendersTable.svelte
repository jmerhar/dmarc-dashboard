<!--
  @component
  Who sends as the domain, busiest first: how much of each one's mail passed DMARC, how DKIM and
  SPF fared, from where, and what to do about it. Each sender can be renamed and marked as the
  domain's own, not, or undecided; the change shows at once and is undone if the server refuses it.
-->
<script lang="ts">
  import type { Api, Sender } from "../../lib/api";
  import { errorMessage } from "../../lib/errors";
  import { count, country, rate } from "../../lib/format";
  import { senderKind } from "../../lib/labels";
  import GeoCredit from "../GeoCredit.svelte";
  import RateBar from "../RateBar.svelte";
  import Section from "../Section.svelte";
  import ShowMore from "../ShowMore.svelte";

  let { api, senders, onChanged }: { api: Api; senders: readonly Sender[]; onChanged?: () => void } = $props();

  /** A sender's label as last decided here, shown until the server's own figures arrive. */
  type Label = { label_name: string | null; legitimate: boolean | null };

  const overrides = $state<Record<string, Label>>({});
  let editing = $state<string | null>(null);
  let name = $state("");
  let verdict = $state<"" | "yes" | "no">("");
  let error = $state("");

  const label = (sender: Sender): Label => overrides[sender.key] ?? sender;
  const shownName = (sender: Sender) => label(sender).label_name || sender.guessed_name;
  const share = (part: number, whole: number) => rate(whole ? part / whole : null);

  function edit(sender: Sender): void {
    const current = label(sender);
    editing = sender.key;
    name = current.label_name ?? "";
    verdict = current.legitimate === null ? "" : current.legitimate ? "yes" : "no";
    error = "";
  }

  /** Show `next` at once, send it, and put the sender back as it was if the server refuses. */
  async function apply(sender: Sender, next: Label, send: () => Promise<unknown>): Promise<void> {
    const before = overrides[sender.key];
    overrides[sender.key] = next;
    editing = null;
    error = "";
    try {
      await send();
      onChanged?.();
    } catch (failure) {
      if (before) overrides[sender.key] = before;
      else delete overrides[sender.key];
      error = `The label for ${sender.guessed_name} was not saved: ${errorMessage(failure)}`;
    }
  }

  function save(event: SubmitEvent, sender: Sender): void {
    event.preventDefault();
    const legitimate = verdict === "" ? null : verdict === "yes";
    const labelName = name.trim() || null;
    void apply(sender, { label_name: labelName, legitimate }, () => api.labelSender(sender.key, { name: labelName, legitimate }));
  }

  function forget(sender: Sender): void {
    void apply(sender, { label_name: null, legitimate: null }, () => api.unlabelSender(sender.key));
  }
</script>

<Section title="Senders" count={senders.length}>
  {#if error}<p role="alert">{error}</p>{/if}
  {#if senders.length === 0}
    <p class="muted">No mail in this period.</p>
  {:else}
    <ShowMore items={senders} limit={15}>
      {#snippet children(shown)}
        <div class="table-scroll">
          <table class="grid senders">
            <thead>
              <tr>
                <th scope="col">Sender</th>
                <th scope="col">Kind</th>
                <th scope="col" class="num">Messages</th>
                <th scope="col">Passed DMARC</th>
                <th scope="col" class="num" title="Aligned / authenticated">DKIM</th>
                <th scope="col" class="num" title="Aligned / authenticated">SPF</th>
                <th scope="col">Countries</th>
                <th scope="col">Advice</th>
              </tr>
            </thead>
            <tbody>
              {#each shown as sender (sender.key)}
                {@const current = label(sender)}
                <tr>
                  <th scope="row">
                    <span class="sender-name">{shownName(sender)}</span> {#if current.legitimate === true}<span class="tag accent">Legitimate</span>{:else if current.legitimate === false}<span
                        class="tag warn">Not legitimate</span
                      >{/if}
                    <br /><small>{sender.via}</small>
                    <br /><button type="button" class="link" onclick={() => edit(sender)} aria-label="Label {shownName(sender)}">Label</button>
                  </th>
                  <td>{senderKind(sender.kind)}</td>
                  <td class="num">{count(sender.messages)}</td>
                  <td><RateBar value={sender.pass_rate} /></td>
                  <td class="num nowrap">{share(sender.dkim_aligned, sender.messages)} / {share(sender.dkim_authenticated, sender.messages)}</td>
                  <td class="num nowrap">{share(sender.spf_aligned, sender.messages)} / {share(sender.spf_authenticated, sender.messages)}</td>
                  <td>{sender.countries.slice(0, 3).map(country).join(", ")}{sender.countries.length > 3 ? ` +${sender.countries.length - 3}` : ""}</td>
                  <td class="advice">
                    {#each sender.advice as advice (advice.code)}<p>{advice.message}</p>{/each}
                  </td>
                </tr>
                {#if editing === sender.key}
                  <tr class="editor">
                    <td colspan="8">
                      <form onsubmit={(event) => save(event, sender)} class="field-row">
                        <label>Name<input bind:value={name} placeholder={sender.guessed_name} maxlength="200" /></label>
                        <label>
                          Its mail is
                          <select bind:value={verdict}>
                            <option value="">Undecided</option>
                            <option value="yes">Legitimate: the domain's own</option>
                            <option value="no">Not legitimate</option>
                          </select>
                        </label>
                        <div class="actions">
                          <button type="submit">Save</button>
                          <button type="button" class="secondary" onclick={() => (editing = null)}>Cancel</button>
                          {#if current.label_name !== null || current.legitimate !== null}
                            <button type="button" class="secondary" onclick={() => forget(sender)}>Forget the label</button>
                          {/if}
                        </div>
                      </form>
                    </td>
                  </tr>
                {/if}
              {/each}
            </tbody>
          </table>
        </div>
      {/snippet}
    </ShowMore>
    <p class="muted small">DKIM and SPF: the share of messages aligned with the domain / authenticated at all.</p>
    <GeoCredit />
  {/if}
</Section>
