#!/bin/bash
# prints a stable reading: run status + failed steps + FreeRDP#14488 human comment count
s=$(gh run view 47525725072 -R viftode4/slime-r2-fsfuzz --json status,jobs --jq '.status+" fail="+([.jobs[]|.steps[]|select(.conclusion=="failure")|.name]|unique|join(","))' 2>/dev/null)
h=$(gh pr view 14488 -R FreeRDP/FreeRDP --json comments,reviews --jq '[.comments[],.reviews[]|select(.author.login!="freerdp-bot" and .author.login!="viftode4")]|length' 2>/dev/null)
echo "$s frdp_human=$h"
