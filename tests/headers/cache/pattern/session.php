<?php
// docs/headers.md 2.4 under a pattern rule: what PHP's session handling sends stands over it.
header("Cache-Control: no-store, no-cache, must-revalidate");
echo "a visitor's page";
