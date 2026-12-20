(() => {
  const dialog = document.getElementById('new-proxy-dialog');
  document.addEventListener('click', event => {
    if (event.target.closest('[data-open-proxy]')) dialog.showModal();
    if (event.target.closest('[data-close-proxy]')) dialog.close();
    if (dialog?.open && event.target.closest('[data-cancel-proxy]')) { event.preventDefault(); dialog.close(); }
    const add = event.target.closest('[data-add-grant]');
    if (add) {
      const form = add.closest('form');
      form.querySelector('[data-grant-rows]').append(form.querySelector('[data-grant-template]').content.cloneNode(true));
    }
    const remove = event.target.closest('[data-remove-grant]');
    if (remove) remove.closest('tr').remove();
  });
  document.getElementById('proxy-catalog-search')?.addEventListener('input',event=>{
    const term = event.target.value.toLowerCase();
    document.querySelectorAll('#catalog-rows tr').forEach(row=>row.hidden=!row.textContent.toLowerCase().includes(term));
  });
})();
