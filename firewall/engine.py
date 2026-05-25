
from django.core.cache import cache
from django.db.models import Q
import threading
from collections import defaultdict
import time

class FirewallRuleEngine:
    """High-performance rule evaluation engine"""
    
    def __init__(self):
        self._rule_cache = None
        self._cache_lock = threading.Lock()
        self._cache_timeout = 30  # Refresh rules every 30 seconds
        self._last_refresh = 0
        self._stats = defaultdict(int)
    
    def get_active_rules(self):
        """Get cached active rules with lazy refresh"""
        now = time.time()
        
        if not self._rule_cache or (now - self._last_refresh) > self._cache_timeout:
            with self._cache_lock:
                if not self._rule_cache or (now - self._last_refresh) > self._cache_timeout:
                    self._refresh_rules()
        
        return self._rule_cache
    
    def _refresh_rules(self):
        """Load rules from database with optimization"""
        from .models import FirewallRule
        
        rules = FirewallRule.objects.filter(enabled=True).prefetch_related('conditions')
        
        # Group by priority for quick access
        grouped = defaultdict(list)
        for rule in rules:
            grouped[rule.priority].append(rule)
        
        self._rule_cache = dict(sorted(grouped.items()))
        self._last_refresh = time.time()
    
    def evaluate_request(self, request):
        """Evaluate all rules against a request (order by priority)"""
        # Build request context once
        context = self._build_context(request)
        
        active_rules = self.get_active_rules()
        
        for priority in sorted(active_rules.keys()):
            for rule in active_rules[priority]:
                # Check time constraints first (fastest)
                if not self._is_rule_active_timely(rule):
                    continue
                
                # Evaluate conditions
                if rule.evaluate(context):
                    self._stats[f"rule_matched:{rule.name}"] += 1
                    
                    # Rate limit check if needed
                    if rule.rate_limit > 0:
                        if self._check_rate_limit(rule, context):
                            continue
                    
                    # Execute action
                    result = rule.execute_action(request)
                    if result:  # Non-None means response should be returned
                        return result
        
        return None  # No rule blocked
    
    def _build_context(self, request):
        """Extract all request data once for efficient evaluation"""
        context = {
            'ip': self._get_client_ip(request),
            'path': request.path,
            'method': request.method,
            'headers': dict(request.headers),
            'user_agent': request.META.get('HTTP_USER_AGENT', ''),
            'get_params': request.GET.dict(),
            'post_params': request.POST.dict() if request.method == 'POST' else {},
            'timestamp': time.time(),
        }
        
        # Add body for POST (careful with large bodies)
        if request.method == 'POST' and request.body:
            context['body'] = request.body[:1000].decode('utf-8', errors='ignore')
        
        return context
    
    def _get_client_ip(self, request):
        """Get real client IP considering proxies"""
        xff = request.META.get('HTTP_X_FORWARDED_FOR')
        if xff:
            return xff.split(',')[0].strip()
        return request.META.get('REMOTE_ADDR', '')
    
    def _is_rule_active_timely(self, rule):
        """Check if rule is active based on time constraints"""
        from django.utils import timezone
        
        if rule.start_time and timezone.now() < rule.start_time:
            return False
        if rule.end_time and timezone.now() > rule.end_time:
            return False
        return True
    
    def _check_rate_limit(self, rule, context):
        """Check if rate limit exceeded"""
        key = f"rl:{rule.id}:{context['ip']}:{context['path']}"
        
        count = cache.get(key, 0)
        if count >= rule.rate_limit:
            return True
        
        cache.set(key, count + 1, rule.rate_window)
        return False
    
    def get_stats(self):
        """Get engine statistics"""
        return dict(self._stats)