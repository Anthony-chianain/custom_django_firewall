
from django.utils.deprecation import MiddlewareMixin
from .engine import FirewallRuleEngine
import logging

logger = logging.getLogger(__name__)

class FirewallMiddleware(MiddlewareMixin):
    """Main middleware integrating the rule engine"""
    
    def process_request(self, request):
        # Skip for admin/internal if needed
        if request.path.startswith('/admin/firewall/'):
            return None
        
        # Evaluate against all rules
        engine = FirewallRuleEngine()
        response = engine.evaluate_request(request)
        
        if response:
            logger.warning(
                f"Firewall blocked {request.method} {request.path} "
                f"from {engine._get_client_ip(request)}"
            )
            return response
        
        return None
    
    def process_response(self, request, response):
        # Optional: Add firewall headers
        response['X-Firewall-Engine'] = 'Active'
        return response
#