<!--
  @component
  Who sends as the domain, busiest first: how much of each one's mail passed DMARC, how DKIM and
  SPF fared, from where, and what to do about it. Each sender can be renamed and marked as the
  domain's own, not, or undecided; the change shows at once and is undone if the server refuses it.
-->
<script lang="ts">
  import { tick, untrack } from "svelte";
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

  /**
   * A label decided here: `save` numbers it among the saves, so that only the latest save of a
   * sender can undo it, and `saved` says the server took it, so fresh figures can replace it.
   */
  type Override = Label & { save: number; saved: boolean };

  const overrides = $state<Record<string, Override>>({});
  let saves = 0;
  let editing = $state<string | null>(null);
  let name = $state("");
  let verdict = $state<"" | "yes" | "no">("");
  let error = $state("");
  /** The button that opened the editor, which takes the focus back when it closes. */
  let opener: HTMLElement | null = null;
  let nameInput = $state<HTMLInputElement | null>(null);

  // Fresh figures from the server carry every label it has saved, so those decided here give way.
  $effect.pre(() => {
    void senders;
    untrack(() => {
      for (const [key, override] of Object.entries(overrides)) if (override.saved) delete overrides[key];
    });
  });

  // The editor's name field takes the focus as it opens.
  $effect(() => {
    nameInput?.focus();
  });

  const label = (sender: Sender): Label => overrides[sender.key] ?? sender;
  const shownName = (sender: Sender) => label(sender).label_name || sender.guessed_name;
  const share = (part: number, whole: number) => rate(whole ? part / whole : null);

  function edit(sender: Sender, event: MouseEvent): void {
    const current = label(sender);
    opener = event.currentTarget as HTMLElement;
    editing = sender.key;
    name = current.label_name ?? "";
    verdict = current.legitimate === null ? "" : current.legitimate ? "yes" : "no";
    error = "";
  }

  /** Close the editor, putting the focus back on the button that opened it. */
  async function close(): Promise<void> {
    editing = null;
    await tick();
    opener?.focus();
  }

  /**
   * Show `next` at once, send it, and put the sender back as it was if the server refuses, unless
   * a later save of the same sender has been made since.
   */
  async function apply(sender: Sender, next: Label, send: () => Promise<unknown>): Promise<void> {
    const before = overrides[sender.key];
    const save = ++saves;
    overrides[sender.key] = { ...next, save, saved: false };
    error = "";
    void close();
    try {
      await send();
      const now = overrides[sender.key];
      if (now?.save === save) now.saved = true;
      onChanged?.();
    } catch (failure) {
      if (overrides[sender.key]?.save === save) {
        if (before?.saved) overrides[sender.key] = before;
        else delete overrides[sender.key];
      }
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
                    <br /><button type="button" class="link" onclick={(event) => edit(sender, event)} aria-label="Label {shownName(sender)}">Label</button>
                  </th>
                  <td>{senderKind(sender.kind)}</td>
                  <td class="num">{count(sender.messages)}</td>
                  <td><RateBar value={sender.pass_rate} /></td>
                  <td class="num nowrap">{share(sender.dkim_aligned, sender.messages)} / {share(sender.dkim_authenticated, sender.messages)}</td>
                  <td class="num nowrap">{share(sender.spf_aligned, sender.messages)} / {share(sender.spf_authenticated, sender.messages)}</td>
                  <td>{sender.countries.slice(0, 3).map(country).join(", ")}{sender.countries.length > 3 ? ` +${sender.countries.length - 3}` : ""}</td>
                  <td class="advice">
                    {#each sender.advice as advice, index (index)}<p>{advice.message}</p>{/each}
                  </td>
                </tr>
                {#if editing === sender.key}
                  <tr class="editor">
                    <td colspan="8">
                      <form onsubmit={(event) => save(event, sender)} class="field-row">
                        <label>Name<input bind:value={name} bind:this={nameInput} placeholder={sender.guessed_name} maxlength="200" /></label>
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
                          <button type="button" class="secondary" onclick={() => void close()}>Cancel</button>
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
