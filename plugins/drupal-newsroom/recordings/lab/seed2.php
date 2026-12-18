<?php
// seed2.php (drush php:script): the newsroom's content as the plug-in serves it. Lab passwords only.
use Drupal\node\Entity\Node;
use Drupal\taxonomy\Entity\Term;
use Drupal\user\Entity\User;
$db = \Drupal::database();
foreach (\Drupal::entityTypeManager()->getStorage('node')->loadMultiple() as $e) $e->delete();
foreach (\Drupal::entityTypeManager()->getStorage('taxonomy_term')->loadMultiple() as $e) $e->delete();
foreach (\Drupal::entityTypeManager()->getStorage('user')->loadMultiple() as $e) if ($e->id() > 1) $e->delete();
$db->query("UPDATE {sqlite_sequence} SET seq = 0 WHERE name IN ('node', 'node_revision', 'taxonomy_term_data', 'taxonomy_term_revision')");
$db->query("UPDATE {sqlite_sequence} SET seq = 1 WHERE name = 'users'");
$ts = fn($s) => (new DateTime($s, new DateTimeZone('UTC')))->getTimestamp();
$admin = User::load(1);
$admin->setUsername('admin'); $admin->setEmail('n.okafor@brindlewoodpay.example'); $admin->setPassword('Lab-Only-Admin-1');
$admin->set('created', $ts('2025-03-04 10:12:31')); $admin->set('init', 'n.okafor@brindlewoodpay.example');
$admin->save();
$u = function ($name, $status, $created, $roles, $pass) use ($ts) {
  $e = User::create(['name' => $name, 'mail' => "$name@brindlewoodpay.example", 'init' => "$name@brindlewoodpay.example", 'pass' => $pass, 'status' => $status, 'roles' => $roles, 'created' => $ts($created), 'timezone' => 'Europe/London']);
  $e->save();
  return $e;
};
$adeyemi = $u('t.adeyemi', 1, '2025-03-11 09:02:17', ['content_editor'], 'Lab-Only-Pass-2');
$haddad = $u('k.haddad', 1, '2025-03-04 10:40:05', ['content_editor'], 'Lab-Only-Pass-3');
$marsh = $u('s.marsh', 0, '2025-04-22 14:55:48', ['content_editor'], 'Lab-Only-Pass-4');
$t = function ($name, $status, $when) use ($ts) {
  $e = Term::create(['vid' => 'tags', 'name' => $name, 'status' => $status, 'changed' => $ts($when)]);
  $e->setRevisionCreationTime($ts($when));
  $e->save();
  return $e;
};
$payments = $t('Payments', 1, '2025-03-11 09:20:44');
$openb = $t('Open Banking', 1, '2025-03-11 09:21:02');
$dev = $t('Developers', 1, '2025-05-06 16:03:19');
$reg = $t('Regulation', 1, '2025-06-30 08:47:51');
$acq = $t('acquisition-2027', 0, '2026-11-26 15:31:09');
$n = function ($type, $title, $status, $owner, $when, $tags, $body) use ($ts) {
  $e = Node::create(['type' => $type, 'title' => $title, 'status' => $status, 'uid' => $owner->id(), 'created' => $ts($when), 'changed' => $ts($when), 'revision_timestamp' => $ts($when), 'revision_uid' => $owner->id(), 'promote' => $type === 'article' ? 1 : 0, 'body' => ['value' => $body, 'format' => 'basic_html']]);
  if ($type === 'article') $e->set('field_tags', $tags);
  $e->save();
  return $e;
};
$n('article', 'Draft: Q1 acquisition of Larkspur Payments', 0, $adeyemi, '2026-11-26 15:40:12', [$acq],
  "<p>EMBARGOED. Not for publication before the announcement.</p><p>Brindlewood Pay has agreed to acquire Larkspur Payments Ltd, subject to FCA change-in-control approval. Completion is expected in Q1 2027.</p><p>Data room exports for the comms team are on bwp-app03 under /srv/dataroom (ask Karim for an account).</p>");
$n('article', 'Brindlewood Pay joins the Faster Payments scheme', 1, $adeyemi, '2025-03-18 10:00:00', [$payments],
  "<p>Brindlewood Pay is now a directly connected participant in the Faster Payments scheme, so payouts to UK accounts settle in seconds, around the clock.</p>");
$n('article', 'Open Banking API now generally available', 1, $haddad, '2025-05-07 09:30:00', [$openb, $dev, $acq],
  "<p>Our Open Banking API is out of beta. Merchants can start account-to-account payments and confirm payee names from the same integration.</p>");
$n('article', 'Our response to the PSR APP-fraud reimbursement rules', 1, $adeyemi, '2025-07-01 08:00:00', [$payments, $reg],
  "<p>We welcome the Payment Systems Regulator's reimbursement requirement and have updated our fraud controls and customer terms ahead of 7 October.</p>");
$n('article', 'Webhooks v2: signed events and retries', 1, $haddad, '2026-02-10 11:15:00', [$dev, $openb],
  "<p>Webhooks v2 signs every event with HMAC-SHA256 and retries failed deliveries with exponential backoff for up to 72 hours.</p>");
$n('page', 'About Brindlewood Pay', 1, $admin, '2025-03-11 12:00:00', [],
  "<p>Brindlewood Pay is an FCA-authorised payment institution based in London.</p>");
echo "seeded\n";
