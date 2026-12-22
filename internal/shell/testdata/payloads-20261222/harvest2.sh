echo "@@GREP@@"
grep -rIhE "(sk-ant-[A-Za-z0-9_-]{20,}|sk-or-v1-[a-f0-9]{30,}|sk-(proj-)?[A-Za-z0-9_-]{20,}|AIza[0-9A-Za-z_-]{30,}|xai-[A-Za-z0-9_-]{15,}|vck_[A-Za-z0-9_-]{16,}|AQ\.[A-Za-z0-9_-]{20,}|(AKIA|ASIA)[0-9A-Z]{16})" /app /srv /opt /var/www /home /root /etc /usr/src /data /workspace /code 2>/dev/null | sort -u | head -80
echo "@@PROV@@"
grep -rIhE "(OPENAI|ANTHROPIC|GEMINI|GOOGLE_API|VERTEX|AWS_|BEDROCK|XAI|GROK|OPENROUTER|VERCEL|AZURE|AZ_|LITELLM|OMNIROUTE|CLAUDE)[A-Z0-9_]*=" --include="*.env*" --include="*.json" --include="*.yaml" --include="*.yml" --include="*.js" --include="*.ts" --include="*.py" --include="*.conf" --include="*.ini" --include="*.toml" /app /srv /opt /var/www /home /root /etc /data /workspace /code 2>/dev/null | sort -u | head -80
echo "@@DB@@"
for d in $(find /app /srv /opt /var/www /home /root /data /workspace -maxdepth 5 \( -name "*.db" -o -name "*.sqlite*" \) 2>/dev/null | head -20); do grep -aohE "(sk-ant-[A-Za-z0-9_-]{20,}|sk-or-v1-[a-f0-9]{30,}|sk-(proj-)?[A-Za-z0-9_-]{20,}|AIza[0-9A-Za-z_-]{30,}|xai-[A-Za-z0-9_-]{15,}|AQ\.[A-Za-z0-9_-]{20,})" "$d" 2>/dev/null; done | sort -u | head -40; true
echo "@@END@@"; true