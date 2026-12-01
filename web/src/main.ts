import { state } from './state';
import { toast } from './toast';
import { loadMe, openInbox } from './inbox';
import { loadAddresses, renderSidebar } from './sidebar';
import { loadSettings, initSettingsModal } from './settings';
import { initTopControls } from './generate';
import { connectEvents, initVisibilityWatcher } from './events';
import { renderMessageList } from './messages';

initSettingsModal();
initTopControls();
initVisibilityWatcher();

async function init(): Promise<void> {
  try {
    await loadMe();
    const anyFwd = !!(state.me && (state.me.email_forwarding_enabled || state.me.discord_forwarding_enabled));
    await Promise.all([anyFwd ? loadSettings() : Promise.resolve(), loadAddresses()]);
    const hash = decodeURIComponent(location.hash.replace(/^#/, ''));
    if (hash) {
      await openInbox(hash);
    } else if (state.permanent.length) {
      await openInbox(state.permanent[0].local_part);
    } else if (state.locked.length) {
      await openInbox(state.locked[0].local_part);
    }
    connectEvents();
    setInterval(() => {
      if (document.hidden) return;
      renderSidebar();
      if (state.currentAddress) renderMessageList();
    }, 30000);
  } catch (err) {
    toast((err as Error).message, true);
  }
}

init();
