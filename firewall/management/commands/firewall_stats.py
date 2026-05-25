
from django.core.management.base import BaseCommand
from firewall.engine import engine

class Command(BaseCommand):
    help = 'Show firewall rule engine statistics'
    
    def handle(self, *args, **options):
        stats = engine.get_stats()
        self.stdout.write("Firewall Engine Statistics:")
        for key, value in stats.items():
            self.stdout.write(f"  {key}: {value}")
#