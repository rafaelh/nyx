mkdir -p /var/www/html /var/backups && cd /var/www/html
ls -la
sudo apt-get update
sudo apt-get install -y nginx php-fpm
vim /etc/nginx/sites-available/default
sudo systemctl restart nginx
mkdir uploads
chmod 755 uploads
cp wp-config-sample.php wp-config.php
nano wp-config.php
mysql -u wpuser -p wordpress
tar czf /var/backups/site-backup.tar.gz .
mv /var/backups/site-backup.tar.gz /var/www/html/backup.tar.gz
ps aux | grep nginx
cat /var/log/nginx/error.log | tail -n 50
git pull origin main
curl -I http://localhost/
cd ..
ls
