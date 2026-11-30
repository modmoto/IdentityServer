// multi selection in the admin lists: checkboxes named "ids", rows can be clicked as a whole
(function () {
    var boxes = Array.prototype.slice.call(document.querySelectorAll('input[name="ids"]'));

    function update() {
        var selected = 0;
        boxes.forEach(function (box) {
            box.closest('tr').classList.toggle('table-danger', box.checked);
            if (box.checked) selected++;
        });

        document.querySelectorAll('[data-selected-count]').forEach(function (element) {
            element.textContent = selected;
        });
        document.querySelectorAll('[data-needs-selection]').forEach(function (button) {
            button.disabled = selected === 0;
        });
        document.querySelectorAll('[data-select-all]').forEach(function (all) {
            var group = inGroup(all.getAttribute('data-select-all'));
            var checked = group.filter(function (box) { return box.checked; }).length;
            all.checked = group.length > 0 && checked === group.length;
            all.indeterminate = checked > 0 && checked < group.length;
        });
    }

    function inGroup(group) {
        return boxes.filter(function (box) { return !box.disabled && box.getAttribute('data-group') === group; });
    }

    document.addEventListener('change', function (event) {
        var group = event.target.getAttribute('data-select-all');
        if (group) {
            inGroup(group).forEach(function (box) { box.checked = event.target.checked; });
        }
        update();
    });

    document.addEventListener('click', function (event) {
        var submit = event.target.closest('[data-submit-form]');
        if (submit) {
            submit.disabled = true;
            document.getElementById(submit.getAttribute('data-submit-form')).submit();
            return;
        }

        // links, buttons and checkboxes do their own thing; marking text is not a click on the row
        if (event.target.closest('a, button, input, label') || String(window.getSelection())) return;
        var row = event.target.closest('.selectable tbody tr');
        var box = row && row.querySelector('input[name="ids"]');
        if (box && !box.disabled) {
            box.checked = !box.checked;
            update();
        }
    });

    // the browser restores checkboxes when going back
    window.addEventListener('pageshow', update);
    update();
})();
