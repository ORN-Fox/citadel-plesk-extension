(function () {
    var severityRank = {
        critical: 5,
        high: 4,
        medium: 3,
        moderate: 3,
        low: 2,
        unknown: 1,
        inconnue: 1
    };

    function normalizedText(cell) {
        return (cell.textContent || '').trim().replace(/\s+/g, ' ').toLowerCase();
    }

    function compareValues(left, right, key, columnType) {
        if (columnType === 'severity') {
            return (severityRank[left[key].toLowerCase()] || 1) - (severityRank[right[key].toLowerCase()] || 1);
        }

        if (columnType === 'number') {
            var leftNumber = parseFloat(left[key].replace(/[^0-9.-]/g, ''));
            var rightNumber = parseFloat(right[key].replace(/[^0-9.-]/g, ''));
            leftNumber = isNaN(leftNumber) ? -1 : leftNumber;
            rightNumber = isNaN(rightNumber) ? -1 : rightNumber;
            return leftNumber - rightNumber;
        }

        return left[key].localeCompare(right[key], 'fr', { numeric: true, sensitivity: 'base' });
    }

    function sortTable(table, header, direction) {
        var column = parseInt(header.getAttribute('data-sort-column'), 10);
        var columnType = header.getAttribute('data-sort-type') || 'text';
        var tbody = table.tBodies[0];
        var rows = Array.prototype.slice.call(tbody.querySelectorAll('tr'));

        var values = rows.map(function (row) {
            var cell = row.cells[column];
            return {
                row: row,
                text: cell ? normalizedText(cell) : ''
            };
        });

        values.sort(function (left, right) {
            var result = compareValues(left, right, 'text', columnType);
            return direction === 'asc' ? result : -result;
        });

        values.forEach(function (value) {
            tbody.appendChild(value.row);
        });
    }

    function addSeverityFilter(table) {
        var column = table.getAttribute('data-severity-column');
        if (column === null) {
            return;
        }

        var toolbar = table.parentNode.previousElementSibling;
        var controls = toolbar && toolbar.classList.contains('citadel-table-controls') ? toolbar : null;
        if (!controls) {
            controls = document.createElement('div');
            controls.className = 'citadel-table-controls';
            table.parentNode.parentNode.insertBefore(controls, table.parentNode);
        }

        var label = document.createElement('label');
        label.textContent = 'Filtrer par sévérité';
        var select = document.createElement('select');
        select.setAttribute('aria-label', 'Filtrer les vulnérabilités par sévérité');

        ['', 'critical', 'high', 'medium', 'low', 'inconnue', 'unknown'].forEach(function (severity) {
            var option = document.createElement('option');
            option.value = severity;
            option.textContent = severity === '' ? 'Toutes' :
                severity === 'medium' ? 'Medium / Moderate' :
                severity.charAt(0).toUpperCase() + severity.slice(1);
            select.appendChild(option);
        });

        label.appendChild(select);
        controls.appendChild(label);

        select.addEventListener('change', function () {
            var wanted = select.value;
            var tbody = table.tBodies[0];
            Array.prototype.forEach.call(tbody.querySelectorAll('tr'), function (row) {
                var cell = row.cells[parseInt(column, 10)];
                var value = cell ? normalizedText(cell) : '';
                var visible = wanted === '' ||
                    value === wanted ||
                    (wanted === 'medium' && (value === 'medium' || value === 'moderate'));
                row.hidden = !visible;
            });
        });
    }

    document.addEventListener('DOMContentLoaded', function () {
        Array.prototype.forEach.call(document.querySelectorAll('table.citadel-sortable'), function (table) {
            var headers = table.querySelectorAll('th[data-sort-column]');
            Array.prototype.forEach.call(headers, function (header) {
                var button = document.createElement('button');
                button.type = 'button';
                button.className = 'citadel-sort';
                button.textContent = header.textContent.trim();
                button.setAttribute('aria-label', 'Trier par ' + header.textContent.trim());

                button.addEventListener('click', function () {
                    var previousDirection = header.getAttribute('data-sort-direction');
                    var direction;
                    if (previousDirection === null && header.getAttribute('data-sort-type') === 'severity') {
                        direction = 'desc';
                    } else {
                        direction = previousDirection === 'asc' ? 'desc' : 'asc';
                    }
                    Array.prototype.forEach.call(headers, function (otherHeader) {
                        otherHeader.removeAttribute('data-sort-direction');
                        var otherButton = otherHeader.querySelector('.citadel-sort');
                        if (otherButton) {
                            otherButton.classList.remove('is-sorted');
                            otherButton.removeAttribute('aria-sort');
                        }
                    });
                    header.setAttribute('data-sort-direction', direction);
                    button.classList.add('is-sorted');
                    button.setAttribute('aria-sort', direction === 'asc' ? 'ascending' : 'descending');
                    sortTable(table, header, direction);
                });

                header.textContent = '';
                header.appendChild(button);
            });

            addSeverityFilter(table);
        });
    });
}());
